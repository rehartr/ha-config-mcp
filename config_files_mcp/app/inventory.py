"""Device inventory: every connected device, where it hangs off the network, live rates.

Merges Home Assistant's device registry (names, rooms, firmware; read over HA's websocket, so
changes arrive at once), the UniFi console (addresses, what each client is connected to, rates;
see inv_unifi.py) and an optional hand-kept YAML file (names, categories, things HA can't see).
Results go to HA as sensor.device_inventory* states. The dashboard sends back requests as
`device_inventory_action` events, which only admins can fire.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import httpx
import websockets
import yaml

from inv_unifi import Unifi, UnifiError, fingerprint

log = logging.getLogger("config_files_mcp.inventory")

KEEP_DAYS = 30        # an offline device is dropped after this long
CHUNK = 13000         # bytes of JSON per sensor; HA's recorder refuses attributes over 16 kB
WATCH_SECONDS = 100   # the dashboard renews its request for live rates more often than this
NETWORK_CAT = "net"
UNKNOWN_CAT = "un"


def clean_name(n: str) -> str:
    n = re.sub(r"\((ethernet|wifi|wi-fi)\)", "", n or "", flags=re.I).replace("_", " ")
    return re.sub(r"\s+", " ", n).strip()


def _doms(dev: dict) -> dict[str, str]:
    return {str(i[0]).split(":")[0]: str(i[1]) for i in dev.get("identifiers") or [] if len(i) > 1}


def _dev_name(dev: dict) -> str:
    return (dev.get("name_by_user") or dev.get("name") or "").strip()


def firmware(dev: dict) -> str:
    v = str(dev.get("sw_version") or "").strip()
    if not v or v.startswith("Zigbee2MQTT"):  # Zigbee2MQTT fills in its own version when it has none
        return ""
    dom, model = _doms(dev), dev.get("model") or ""
    if "apple_tv" in dom and "homepod" not in model.lower():
        return f"tvOS {v}"
    if "mobile_app" in dom:
        for start, os in (("Mac", "macOS"), ("iPhone", "iOS"), ("iPad", "iPadOS")):
            if model.startswith(start):
                return f"{os} {v}"
    return v


class Index:
    """The device registry, by MAC address and by 'integration|name'."""

    def __init__(self, devices: list[dict], areas: dict[str, str]):
        self.areas = areas
        self.devices = [d for d in devices if not d.get("disabled_by")]
        self.by_mac: dict[str, list[dict]] = {}
        self.by_ref: dict[str, dict] = {}
        for d in self.devices:
            for c in d.get("connections") or []:
                if c[0] == "mac":
                    self.by_mac.setdefault(str(c[1]).lower(), []).append(d)
            for dom, ident in _doms(d).items():
                self.by_ref.setdefault(f"{dom}|{ident}".lower(), d)
                for n in (d.get("name"), d.get("name_by_user")):
                    if n:
                        self.by_ref.setdefault(f"{dom}|{n}".lower(), d)

    def area(self, devs: list[dict]) -> str:
        return next((self.areas[d["area_id"]] for d in devs if d.get("area_id") in self.areas), "")


def _vlan(cfg: dict, ip: str, vlan) -> int | None:
    try:
        addr = ipaddress.ip_address(ip)
        for v in cfg.get("vlans") or []:
            if v.get("net") and addr in ipaddress.ip_network(v["net"], strict=False):
                return v["id"]
    except ValueError:
        pass
    return int(vlan) if str(vlan or "").isdigit() else None


def build(devices: list[dict], areas: dict[str, str], cfg: dict, uni: dict, store: dict, now: float,
          board: dict[str, str] | None = None) -> list[dict]:
    """Everything known right now, as the list the dashboard draws.

    uni = {"clients", "known", "devices"} from inv_unifi (all empty until the login works).
    store = names / versions / contacts kept in the app's data folder (contacts are added here).
    """
    ix = Index(devices, areas)
    per = {str(k).lower(): v or {} for k, v in (cfg.get("devices") or {}).items()}
    generic = {str(n).lower() for n in cfg.get("generic_names") or []}
    rules = [(r["cat"], re.compile(r["match"], re.I)) for r in cfg.get("rules") or []]
    clients, known, udevs = uni.get("clients") or {}, uni.get("known") or {}, uni.get("devices") or {}
    have_unifi = bool(clients or udevs)
    out: list[dict] = []

    def named(key: str, raw: str, default: str) -> str:
        """A name typed on the dashboard, then the hand-kept one, unless HA's own name has
        changed since: then the newer HA name wins."""
        base = store["raw"].setdefault(key, raw) if raw else store["raw"].get(key, "")
        if raw and raw != base:
            return clean_name(raw)
        return store["names"].get(key) or per.get(key, {}).get("name") or default

    def add(key: str, it: dict, devs: list[dict]) -> dict:
        p = per.get(key, {})
        links = [d for ref in p.get("link") or [] if (d := ix.by_ref.get(str(ref).lower()))]
        alld = links + [d for d in devs if d not in links]
        it["id"] = re.sub(r"[^a-z0-9]", "", key)
        it["a"] = p.get("room") or ix.area(alld) or p.get("area") or "—"
        fw = (board or {}).get(str(p.get("board", "")).lower(), "") or next((f for d in links if (f := firmware(d))), "") or \
            it.get("f") or next((f for d in alld if (f := firmware(d))), "")
        it["f"] = fw or store["versions"].get(key, "")
        if not fw:
            it["fs"] = 1  # settable on the dashboard
        it["md"] = p.get("model") or it.get("md") or next((d["model"] for d in alld if d.get("model")), "") or ""
        it["h"] = [d["id"] for d in alld if d.get("identifiers")] + [d["id"] for d in alld if not d.get("identifiers")]
        if p.get("hub"):
            it["hub"] = p["hub"]
        if p.get("min_open"):
            it["mn"] = int(p["min_open"])  # a shade's lowest allowed opening
        more, g = it.pop("more", False), it["g"]
        if g is None or more:  # by name; "more" adds to a category the device is in anyway
            g = (g or []) + [c for c, rx in rules if rx.search(it["n"]) and c not in (g or [])]
        it["g"] = p.get("cats") or g or ([] if key.startswith("x") else [UNKNOWN_CAT])
        out.append(it)
        return it

    # ---- the network's own gear
    ids: dict[str, str] = {}
    gw = next((m for m, d in udevs.items() if d["kind"] == "gw"), "")
    core = next((m for m, p in per.items() if p.get("hub") == "core"), "") or \
        next((m for m, d in udevs.items() if d["kind"] == "sw" and d["up_mac"] == gw), "")
    for m, d in udevs.items():
        ids[m] = per.get(m, {}).get("hub") or ("udm" if m == gw else "core" if m == core else f"{d['kind']}_{m.replace(':', '')}")
    for m, p in per.items():
        if p.get("hub"):
            ids.setdefault(m, p["hub"])

    def poe(sw: str, port) -> bool:
        return port in (udevs.get(sw, {}).get("poe") or ())

    for m, d in udevs.items():
        if now - (d["seen"] or now) > KEEP_DAYS * 86400:
            continue
        up = d["up_mac"]
        it = {"k": m, "n": named(m, d["alias"], clean_name(d["alias"]) or d["model"]), "m": m, "f": d["ver"], "md": d["model"],
              "ip": per.get(m, {}).get("ip") or d["ip"], "p": None if m == gw else ids.get(up) or "core", "s": None,
              "l": "wifi" if d["up_wifi"] else "poe" if poe(up, d["up_port"]) else "eth", "g": [NETWORK_CAT],
              "kind": d["kind"], "off": not d["online"], "hub": ids[m], "seen": d["seen"]}
        it["v"] = _vlan(cfg, it["ip"], None)
        add(m, it, ix.by_mac.get(m, []))

    # ---- everything with an IP address
    if have_unifi:
        macs = {**{m: c for m, c in known.items() if now - c["seen"] < KEEP_DAYS * 86400}, **clients}
    else:  # no UniFi yet: what HA's own registry has seen, without addresses or connections
        macs = {m: None for m in ix.by_mac}
    # "also": the same device's other network ports (Wi-Fi and Ethernet), shown as one
    also = {str(o).lower(): m for m, p in per.items() for o in p.get("also") or []}
    for o, m in also.items():
        c = macs.pop(o, None)
        cur = macs.get(m)
        if c and (not cur or (c["online"], c["seen"]) > (cur["online"], cur["seen"])):
            macs[m] = c
    contacts = store["contacts"]
    for m, c in sorted(macs.items()):
        p = per.get(m, {})
        if m in udevs or p.get("skip"):
            continue
        devs = [d for x in [m, *(p.get("also") or [])] for d in ix.by_mac.get(x, [])]
        own = sorted((d for d in devs if d.get("identifiers")), key=lambda d: "meross_lan" not in _doms(d))
        plain = [d for d in devs if not d.get("identifiers")]
        if not c and not plain and not p and not any("meross_lan" in _doms(d) for d in own):
            continue  # a MAC that isn't on this network (Bluetooth, AirPlay, bridges)
        c = c or {"alias": "", "host": "", "oui": "", "ip": "", "wired": False, "on_mac": "", "port": None, "vlan": None,
                  "signal": None, "seen": 0, "online": True}
        meross = any("meross_lan" in _doms(d) for d in own)
        cand = [_dev_name(d) for d in own if d.get("name_by_user") or meross] + [c["alias"]] + [_dev_name(d) for d in own] \
            + [d["name_by_user"] for d in plain if d.get("name_by_user")]
        raw = next((n for n in cand if n and n.lower() not in generic), "")
        name = named(m, raw, clean_name(raw))
        it = {"k": m, "m": c.get("mac") or m, "ip": p.get("ip") or c["ip"], "s": c["signal"], "off": not c["online"], "seen": c["seen"],
              "p": ids.get(c["on_mac"]) or ("core" if c["wired"] or not have_unifi else None),
              "l": ("poe" if poe(c["on_mac"], c["port"]) else "eth") if c["wired"] else "wifi", "g": None}
        if not have_unifi:
            it["l"] = "wifi" if meross else "eth" if p.get("hub") else "unk"
        it["v"] = _vlan(cfg, it["ip"], c["vlan"])
        if it["p"] is None:  # offline and UniFi doesn't say where it was: keep the last place we saw
            it["p"] = store["where"].get(m) or "core"
        elif c["online"] and have_unifi:
            store["where"][m] = it["p"]
        if name:
            it["n"] = name
        else:
            n = contacts.setdefault(m, max(contacts.values(), default=0) + 1)
            it["n"] = store["names"].get(m) or f"Contact {n:02d}"
            it["g"] = None if m in store["names"] else [UNKNOWN_CAT]
            hint = c["host"] or next((_dev_name(d) for d in devs if _dev_name(d)), "")
            it["md"] = clean_name(hint) or c["oui"] or next((d["manufacturer"] for d in devs if d.get("manufacturer")), "")
        if meross:
            it.update(g=["meross"], more=True)
            # a garage opener's doors are devices of their own: same id plus a channel number
            uuids = {i for d in own if (i := _doms(d).get("meross_lan"))}
            own += [d for d in ix.devices if d not in own and _doms(d).get("meross_lan", "").rpartition("_")[0] in uuids]
        elif re.match(r"ap_|sw_|core|udm", p.get("hub", "")):
            it["g"] = [NETWORK_CAT]
        add(m, it, own + plain)

    # ---- Zigbee, Z-Wave and shades: known to HA only
    hubs = set(ids.values())
    zw_hub = None
    for d in ix.devices:
        dom = _doms(d)
        base = {"ip": "-", "s": None, "v": None, "md": " ".join(x for x in (d.get("manufacturer"), d.get("model")) if x)[:40]}
        if m := re.match(r"zigbee2mqtt_(0x[0-9a-f]+)$", dom.get("mqtt", "")):
            key, base = m[1], {**base, "m": m[1], "l": "zb", "p": "zb" if "zb" in hubs else "core", "g": ["zb"]}
        elif "zwave_js" in dom:
            parts = next((str(i[1]).split("-") for i in d["identifiers"] if i[0] == "zwave_js" and str(i[1]).count("-") == 1), None)
            if not parts:
                continue
            key, base = f"zw{parts[1]}", {**base, "m": f"Node {parts[1]}", "l": "zw", "p": "zw", "g": ["zw"], "more": True}
            if parts[1] == str(cfg.get("zwave_controller", 1)):
                base.update(l="usb", p="ha" if "ha" in hubs else "core", hub="zw")
                zw_hub = key
        elif "hunterdouglas_powerview" in dom and not d.get("connections"):
            key, base = f"pv{dom['hunterdouglas_powerview']}", {**base, "m": "—", "l": "rf", "p": "pv" if "pv" in hubs else "core", "g": ["rf"]}
        else:
            continue
        if per.get(key, {}).get("skip"):
            continue
        raw = _dev_name(d)
        add(key, {"k": key, "n": named(key, raw, clean_name(raw)), **base}, [d])
    if not zw_hub:
        for it in out:
            if it["p"] == "zw":
                it["p"] = "ha" if "ha" in hubs else "core"

    # ---- hand-listed (nothing reports them to HA)
    for x in cfg.get("manual") or []:
        key = "x" + re.sub(r"[^a-z0-9]", "", x["name"].lower())
        devs = [d for r in x.get("link") or [] if (d := ix.by_ref.get(str(r).lower()))]
        add(key, {"k": key, "n": store["names"].get(key) or x["name"], "m": x.get("address", "—"), "f": "", "ip": "-", "s": None, "v": None,
                  "l": x.get("connection", "bt"), "p": x.get("parent"), "g": list(x.get("cats") or []), "md": x.get("model", "")}, devs)
        out[-1]["a"] = ix.area(devs) or x.get("area") or "—"
        if x.get("hub"):
            out[-1]["hub"] = x["hub"]
    return out


class Inventory:
    def __init__(self, settings: dict):
        self.token = settings["supervisor_token"]
        self.root = Path(settings["root"])
        self.file = settings.get("inv_file") or "dashboards/device_inventory.yaml"
        self.board = settings.get("_board")
        self.data = Path(settings["state_dir"]) / "inventory"
        self.data.mkdir(parents=True, exist_ok=True)
        self.store = {"names": {}, "versions": {}, "contacts": {}, "raw": {}, "where": {}, "known": {}, "log": [], "pin": "",
                      **self._load()}
        self.unifi = Unifi(settings.get("unifi_host", ""), settings.get("unifi_username", ""), settings.get("unifi_password", ""),
                           settings.get("unifi_site", "default"), self.store["pin"], self._pin)
        self.status = {"ok": False, "code": "setup", "text": ""}
        self.uni: dict = {"clients": {}, "known": {}, "devices": {}}
        self.reg: list[dict] = []
        self.areas: dict[str, str] = {}
        self.items: list[dict] = []
        self.rev = 0
        self.chunks = 0
        self.hist: dict[str, deque] = {}
        self._acc: dict[str, list[float]] = {}
        self._minute = 0
        self._sig = ""
        self._watch_until = 0.0
        self._kick = asyncio.Event()
        self._lock = asyncio.Lock()
        self._dirty = False

    # ------------------------------------------------------------ storage
    def _load(self) -> dict:
        try:
            return json.loads((self.data / "store.json").read_text())
        except (OSError, ValueError):
            return {}

    def save(self) -> None:
        tmp = self.data / "store.tmp"
        tmp.write_text(json.dumps(self.store))
        tmp.replace(self.data / "store.json")

    def _pin(self, pem: str) -> None:
        self.store["pin"] = pem
        self.save()

    def config(self) -> dict:
        try:
            cfg = yaml.safe_load((self.root / self.file).read_text())
            return cfg if isinstance(cfg, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, yaml.YAMLError) as e:
            log.warning("Could not read %s: %s", self.file, e)
            return getattr(self, "_cfg", {})

    # ------------------------------------------------------------ one pass
    async def poll(self, slow: bool) -> None:
        """slow = also refresh the gear and the console's list of past clients."""
        if not self.unifi.configured:
            self.status = {"ok": False, "code": "setup", "text": "Add the view-only UniFi login in the app's Configuration tab."}
            return
        try:
            clients = await self.unifi.clients()
            if slow or not self.uni["devices"]:
                devices = await self.unifi.devices()
                try:
                    known = await self.unifi.known()
                except UnifiError as e:
                    if e.code != "access":
                        raise
                    known = self.uni["known"]  # the login may not read past clients; live ones still work
                self.uni = {"clients": clients, "devices": devices, "known": known}
            else:
                self.uni = {**self.uni, "clients": clients}
            self.status = {"ok": True, "code": "ok", "text": ""}
        except UnifiError as e:
            if self.status.get("code") != e.code:
                log.warning("UniFi: %s", e)
            self.status = {"ok": False, "code": e.code, "text": str(e)}
            if e.code == "cert" and self.unifi.offered:
                self.status["print"] = fingerprint(self.unifi.offered)

    def _boards(self) -> dict[str, str]:
        last = getattr(self.board, "last", None) or {}
        return {str(i.get("name", "")).lower(): str(i.get("version") or "") for i in last.get("items", [])}

    async def update(self, slow: bool = False) -> None:
        async with self._lock:
            await self.poll(slow)
            now = time.time()
            self._cfg = self.config()
            before = json.dumps([self.store[k] for k in ("contacts", "raw", "where")], sort_keys=True)
            items = build(self.reg, self.areas, self._cfg, self.uni, self.store, now, self._boards())
            self._rates(items, now)
            changed = self._diff(items, now)
            self.items = items
            if changed or before != json.dumps([self.store[k] for k in ("contacts", "raw", "where")], sort_keys=True):
                self.save()
            await self.publish()
            if time.monotonic() < self._watch_until:
                await self.publish_live()

    def _rates(self, items: list[dict], now: float) -> None:
        """One-minute averages for the last hour, for each device's own page."""
        minute = int(now // 60)
        if minute != self._minute:
            for k, (dn, up, n) in self._acc.items():
                self.hist.setdefault(k, deque(maxlen=60)).append([round(dn / n, 1), round(up / n, 1)])
            self._acc, self._minute = {}, minute
        total: dict[str, list[float]] = {}
        for m, c in (self.uni["clients"] if self.status["ok"] else {}).items():
            for k in (m, c["on_mac"]):  # the device, and the access point or switch it is on
                t = total.setdefault(k, [0.0, 0.0])
                t[0] += c["dn"]
                t[1] += c["up"]
        for m, d in self.uni["devices"].items():
            if d.get("wan") and total:
                total[m] = d["wan"]
        for k, (dn, up) in total.items():
            a = self._acc.setdefault(k, [0.0, 0.0, 0])
            a[0] += dn
            a[1] += up
            a[2] += 1

    def _diff(self, items: list[dict], now: float) -> bool:
        """Arrivals, departures and moves since the last pass."""
        cur = {i["k"]: {"n": i["n"], "p": i["p"], "off": bool(i.get("off")), "f": i.get("f", "")} for i in items}
        old, self.store["known"] = self.store["known"], cur
        # nothing to compare with on the first run, and an unreachable console is not a mass departure
        full = self.status["ok"]
        same, self.store["full"] = self.store.get("full") == full, full
        if not old or old == cur:
            return old != cur
        if not same or not full and self.unifi.configured:
            return True
        names = {i["hub"]: i["n"] for i in items if i.get("hub")}
        add = []
        for k, c in cur.items():
            o = old.get(k)
            if not o:
                add.append(["+", k, f"{c['n']} joined"])
            elif o["off"] != c["off"]:
                add.append(["−", k, f"{c['n']} went offline"] if c["off"] else ["+", k, f"{c['n']} is back"])
            elif o["p"] != c["p"] and not c["off"]:
                add.append(["↻", k, f"{c['n']} moved to {names.get(c['p'], c['p'])}"])
            elif o["f"] != c["f"] and o["f"] and c["f"]:
                add.append(["↑", k, f"{c['n']} updated to {c['f']}"])
        add += [["−", k, f"{o['n']} was removed"] for k, o in old.items() if k not in cur]
        at = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds")
        self.store["log"] = ([[s, k, t, at] for s, k, t in add] + self.store["log"])[:300]
        return True

    # ------------------------------------------------------------ to Home Assistant
    @staticmethod
    def slim(i: dict) -> dict:
        d = {k: v for k, v in i.items() if k not in ("k", "s", "seen") and v not in (None, "", False)}
        if i.get("off") and i.get("seen"):
            d["seen"] = i["seen"]
        if i.get("s") is not None:
            d["s"] = 5 * round(i["s"] / 5)  # the exact value is in the live feed; this one shouldn't flap
        return d

    async def publish(self, force: bool = False) -> None:
        rows = [self.slim(i) for i in self.items]
        head = {"unifi": self.status, "vlans": [[v["id"], v["name"]] for v in self._cfg.get("vlans") or []],
                "log": [[s, re.sub(r"[^a-z0-9]", "", k), t, at]
                                                                     for s, k, t, at in self.store["log"][:12]]}
        sig = json.dumps([rows, head], sort_keys=True)
        if sig == self._sig and not force:
            return
        chunks, size = [[]], 0
        for r in rows:
            n = len(json.dumps(r, ensure_ascii=False).encode())
            if size + n > CHUNK and chunks[-1]:
                chunks.append([])
                size = 0
            chunks[-1].append(r)
            size += n
        self.rev = max(self.rev + 1, int(time.time()))
        ok = True
        for n in range(max(len(chunks), self.chunks)):
            part = chunks[n] if n < len(chunks) else []
            ok = await self._state(f"sensor.device_inventory_{n + 1}", len(part),
                                   {"rev": self.rev, "items": part, "friendly_name": f"Device inventory part {n + 1}"}) and ok
        ok = await self._state("sensor.device_inventory", len(rows), {
            "rev": self.rev, "parts": len(chunks), **head, "icon": "mdi:lan-connect", "friendly_name": "Device inventory"}) and ok
        if ok:
            self.chunks, self._sig = len(chunks), sig

    async def publish_live(self) -> None:
        r = {}
        for i in self.items:
            c = self.uni["clients"].get(i["m"])
            if c:
                r[i["id"]] = [round(c["dn"]), round(c["up"])] + ([c["signal"]] if c["signal"] is not None else [])
        wan = next((d["wan"] for d in self.uni["devices"].values() if d.get("wan")), None)
        await self._state("sensor.device_inventory_live", int(time.time()), {"r": r, "wan": wan, "friendly_name": "Device inventory live rates"})

    async def _state(self, entity_id: str, state, attrs: dict) -> bool:
        try:
            async with httpx.AsyncClient(timeout=30) as c:
                r = await c.post(f"http://supervisor/core/api/states/{entity_id}", headers={"Authorization": f"Bearer {self.token}"},
                                 json={"state": state, "attributes": attrs})
            if r.status_code < 400:
                return True
            log.warning("Could not set %s: %s", entity_id, r.status_code)
        except httpx.HTTPError as e:
            log.warning("Could not set %s: %s", entity_id, e)
        return False

    # ------------------------------------------------------------ requests from the dashboard
    async def handle(self, data: dict) -> None:
        act = str(data.get("action", ""))
        if act == "watch":
            fresh = time.monotonic() >= self._watch_until
            self._watch_until = time.monotonic() + WATCH_SECONDS
            if fresh:
                self._kick.set()
            return
        if act == "trust_cert":
            # only the exact certificate the person was shown
            if self.unifi.offered and data.get("print") == fingerprint(self.unifi.offered) and self.unifi.accept_offered():
                log.info("New UniFi certificate accepted on the dashboard")
                self._kick.set()
            return
        it = next((i for i in self.items if i["id"] == str(data.get("id", ""))), None)
        if not it:
            return
        k = it["k"]
        if act == "detail":
            await self._state("sensor.device_inventory_detail", int(time.time()), {
                "id": it["id"], "hist": list(self.hist.get(it["m"], [])), "friendly_name": "Device inventory detail",
                "log": [[s, t, at] for s, kk, t, at in self.store["log"] if kk == k][:8]})
        elif act == "rename":
            name = " ".join(str(data.get("name", "")).split())[:60]
            if not name or re.search(r"[\x00-\x1f<>]", name):
                return
            self.store["names"][k] = name
            self.store["raw"].pop(k, None)  # HA's name is about to change too: start from the new one
            self.save()
            await asyncio.sleep(1.5)
            await self.refresh_registry()
            self._kick.set()
        elif act == "set_version" and it.get("fs"):
            ver = " ".join(str(data.get("version", "")).split())
            if not ver:
                self.store["versions"].pop(k, None)
            elif re.fullmatch(r"[\w .:+~()/·-]{1,40}", ver):
                self.store["versions"][k] = ver
            else:
                return
            self.save()
            self._kick.set()

    # ------------------------------------------------------------ loops
    async def _call(self, kind: str):
        self._mid += 1
        fut = asyncio.get_running_loop().create_future()
        self._wait[self._mid] = fut
        await self._ws.send(json.dumps({"id": self._mid, "type": kind}))
        return await asyncio.wait_for(fut, 30)

    async def refresh_registry(self) -> None:
        reg = await self._call("config/device_registry/list")
        areas = await self._call("config/area_registry/list")
        self.reg, self.areas = reg, {a["area_id"]: a["name"] for a in areas}

    async def _registry_changed(self) -> None:
        if self._dirty:
            return
        self._dirty = True
        await asyncio.sleep(0.7)  # HA sends these in bursts
        self._dirty = False
        try:
            await self.refresh_registry()
            self._kick.set()
        except Exception as e:
            log.warning("Could not re-read the device registry: %s", e)

    async def _listen(self) -> None:
        while self.token:
            try:
                async with websockets.connect("ws://supervisor/core/websocket", max_size=32 * 2**20) as ws:
                    await ws.recv()
                    await ws.send(json.dumps({"type": "auth", "access_token": self.token}))
                    if json.loads(await ws.recv()).get("type") != "auth_ok":
                        raise RuntimeError("auth failed")
                    self._ws, self._mid, self._wait = ws, 10, {}
                    for n, ev in enumerate(("device_inventory_action", "device_registry_updated", "area_registry_updated"), 1):
                        await ws.send(json.dumps({"id": n, "type": "subscribe_events", "event_type": ev}))
                    self._sig = ""  # HA may have restarted and lost the sensors
                    asyncio.create_task(self._registry_changed())
                    async for msg in ws:
                        m = json.loads(msg)
                        if m.get("type") == "result" and m.get("id") in self._wait:
                            f = self._wait.pop(m["id"])
                            if not f.done():
                                f.set_result(m["result"]) if m.get("success") else f.set_exception(RuntimeError(str(m.get("error"))))
                        elif m.get("type") == "event":
                            ev = m["event"]
                            if ev.get("event_type") != "device_inventory_action":
                                asyncio.create_task(self._registry_changed())
                            elif (ev.get("context") or {}).get("user_id"):  # only a signed-in person's request
                                asyncio.create_task(self._safe(self.handle(ev.get("data") or {})))
            except Exception as e:
                log.warning("Inventory listener reconnecting: %s", e)
                await asyncio.sleep(20)

    async def _safe(self, coro) -> None:
        try:
            await coro
        except Exception:
            log.exception("Inventory request failed")

    async def run(self) -> None:
        listener = asyncio.create_task(self._listen())
        slow_at = 0.0
        while not listener.done():
            watched = time.monotonic() < self._watch_until
            if self.reg:
                slow = time.monotonic() >= slow_at
                if slow:
                    slow_at = time.monotonic() + (30 if watched else 300)
                await self._safe(self.update(slow))
            self._kick.clear()
            try:
                await asyncio.wait_for(self._kick.wait(), timeout=5 if watched else 60 if self.reg else 3)
            except asyncio.TimeoutError:
                pass
