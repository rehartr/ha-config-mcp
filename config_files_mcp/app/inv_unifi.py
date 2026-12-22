"""Read-only UniFi client for the device inventory (local UniFi OS console, view-only login).

Only GET requests are made after signing in. The console's certificate is self-signed, so it is
pinned: the first one seen is remembered and any other is refused until someone accepts it on
the dashboard. The password is only ever sent over a connection that matches the pin.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import ssl
import time

import httpx

log = logging.getLogger("config_files_mcp.inventory")


class UnifiError(Exception):
    """code is shown on the dashboard, text goes with it."""

    def __init__(self, code: str, text: str):
        super().__init__(text)
        self.code = code


def fingerprint(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def pinned_context(pem: str) -> ssl.SSLContext:
    """Trust exactly this certificate and nothing else."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # reached by IP address; the pin is what identifies the console
    ctx.verify_flags = ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cadata=pem)
    return ctx


def _num(v) -> float:
    try:
        return max(0.0, float(v or 0))
    except (TypeError, ValueError):
        return 0.0


def kbits(v) -> float:
    """bytes/s -> kb/s"""
    return round(_num(v) * 8 / 1000, 1)


def norm_client(c: dict) -> dict:
    wired = bool(c.get("is_wired"))
    pre = "wired-" if wired else ""
    # UniFi counts from its own side: tx is towards the device (its download)
    return {
        "mac": str(c.get("mac", "")).lower(), "alias": c.get("name") or "", "host": c.get("hostname") or "",
        "oui": c.get("oui") or "", "ip": c.get("ip") or c.get("last_ip") or "", "wired": wired,
        "on_mac": str((c.get("sw_mac") if wired else c.get("ap_mac")) or "").lower(), "port": c.get("sw_port") if wired else None,
        "vlan": c.get("vlan"), "signal": None if wired else c.get("signal"),
        "dn": kbits(c.get(pre + "tx_bytes-r")), "up": kbits(c.get(pre + "rx_bytes-r")),
        "seen": int(_num(c.get("last_seen"))), "online": True,
    }


def norm_known(c: dict) -> dict:
    """A client from the console's history (rest/user): not connected right now."""
    return {
        "mac": str(c.get("mac", "")).lower(), "alias": c.get("name") or "", "host": c.get("hostname") or "",
        "oui": c.get("oui") or "", "ip": c.get("last_ip") or c.get("fixed_ip") or "", "wired": bool(c.get("is_wired")),
        "on_mac": str(c.get("last_uplink_mac") or "").lower(), "port": None, "vlan": None, "signal": None,
        "dn": 0.0, "up": 0.0, "seen": int(_num(c.get("last_seen"))), "online": False,
    }


def norm_device(d: dict) -> dict:
    up = d.get("uplink") or {}
    last = d.get("last_uplink") or {}
    kind = str(d.get("type") or "")
    poe = {p.get("port_idx") for p in d.get("port_table") or [] if _num(p.get("poe_power")) > 0 or p.get("poe_good")}
    return {
        "mac": str(d.get("mac", "")).lower(), "alias": d.get("name") or "", "model": d.get("model") or "",
        "ver": d.get("version") or "", "ip": d.get("ip") or "",
        "kind": "gw" if kind in ("udm", "ugw", "uxg") else "sw" if kind == "usw" else "ap" if kind == "uap" else kind,
        "online": d.get("state") == 1, "seen": int(_num(d.get("last_seen"))),
        "up_mac": str(up.get("uplink_mac") or last.get("uplink_mac") or "").lower(),
        "up_port": up.get("uplink_remote_port") or last.get("uplink_remote_port"),
        "up_wifi": up.get("type") == "wireless", "poe": poe,
        "wan": [kbits(up.get("rx_bytes-r")), kbits(up.get("tx_bytes-r"))] if kind in ("udm", "ugw", "uxg") else None,
    }


class Unifi:
    def __init__(self, host: str, username: str, password: str, site: str = "default", pin: str = "",
                 on_pin=lambda pem: None):
        h, _, p = host.removeprefix("https://").strip("/ ").partition(":")
        self.host, self.port = h, int(p or 443)
        self.auth = {"username": username, "password": password}
        self.site = site or "default"
        self.pin, self.on_pin = pin, on_pin  # PEM text of the accepted certificate
        self.offered = ""                    # a different certificate, waiting for a decision
        self._c: httpx.AsyncClient | None = None
        self._retry_at = 0.0
        self._last_err: UnifiError | None = None

    @property
    def configured(self) -> bool:
        return bool(self.host and self.auth["username"] and self.auth["password"])

    async def _connect(self) -> httpx.AsyncClient:
        try:
            pem = await asyncio.wait_for(
                asyncio.to_thread(ssl.get_server_certificate, (self.host, self.port), timeout=10), 15)
        except (OSError, asyncio.TimeoutError) as e:
            raise UnifiError("offline", "The UniFi console didn't answer.") from e
        if not self.pin:
            self.pin = pem
            self.on_pin(pem)
            log.info("UniFi certificate remembered: sha256 %s", fingerprint(pem))
        elif fingerprint(pem) != fingerprint(self.pin):
            self.offered = pem
            raise UnifiError("cert", "The UniFi console is showing a different certificate than before.")
        self.offered = ""
        c = httpx.AsyncClient(base_url=f"https://{self.host}:{self.port}", verify=pinned_context(self.pin),
                              timeout=20, follow_redirects=False)
        try:
            r = await c.post("/api/auth/login", json={**self.auth, "rememberMe": True})
        except httpx.HTTPError as e:
            await c.aclose()
            raise UnifiError("offline", "The UniFi console didn't answer.") from e
        if r.status_code != 200:
            await c.aclose()
            if r.status_code == 499:
                raise UnifiError("mfa", "This UniFi login asks for a second factor. Use a local, view-only one.")
            if r.status_code in (400, 401, 403):
                raise UnifiError("login", "UniFi refused the username or password.")
            if r.status_code == 429:
                raise UnifiError("login", "UniFi is limiting sign-ins. Trying again in a few minutes.")
            raise UnifiError("offline", f"The UniFi console answered {r.status_code}.")
        return c

    async def close(self) -> None:
        if self._c:
            await self._c.aclose()
        self._c = None

    async def get(self, path: str) -> list[dict]:
        if self._last_err and time.monotonic() < self._retry_at:
            raise self._last_err
        for attempt in (0, 1):
            try:
                if not self._c:
                    self._c = await self._connect()
                r = await self._c.get(f"/proxy/network/api/s/{self.site}/{path}")
                if r.status_code == 401 and attempt == 0:  # session ran out: sign in once more
                    await self.close()
                    continue
                if r.status_code != 200:
                    raise UnifiError("access" if r.status_code in (401, 403) else "offline",
                                     f"UniFi answered {r.status_code} for {path}.")
                self._last_err = None
                return r.json().get("data") or []
            except (httpx.HTTPError, ValueError) as e:
                await self.close()
                err = UnifiError("offline", "Lost the connection to the UniFi console.")
                err.__cause__ = e
            except UnifiError as e:
                await self.close()
                err = e
            # a wrong password must not hammer the console (it locks sign-ins out)
            self._retry_at = time.monotonic() + (300 if err.code in ("login", "mfa", "cert") else 20)
            self._last_err = err
            raise err
        raise UnifiError("access", "UniFi keeps ending the session.")

    def accept_offered(self) -> bool:
        if not self.offered:
            return False
        self.pin, self.offered, self._last_err = self.offered, "", None
        self.on_pin(self.pin)
        return True

    async def clients(self) -> dict[str, dict]:
        return {c["mac"]: c for c in map(norm_client, await self.get("stat/sta")) if c["mac"]}

    async def known(self) -> dict[str, dict]:
        return {c["mac"]: c for c in map(norm_known, await self.get("rest/user")) if c["mac"]}

    async def devices(self) -> dict[str, dict]:
        return {d["mac"]: d for d in map(norm_device, await self.get("stat/device")) if d["mac"]}
