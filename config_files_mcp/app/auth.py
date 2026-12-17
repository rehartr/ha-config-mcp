"""A minimal single-user OAuth 2.1 authorization server for one MCP server.

* Clients register themselves (Dynamic Client Registration), which is what claude.ai does
  for custom connectors. Registration is limited to an allow-list of redirect hosts.
* Authorization shows a password page. The password is the only thing that grants access.
* Codes are single-use and PKCE (S256) is enforced by the SDK's token handler.
* Access tokens last 1 hour; refresh tokens last 90 days and rotate on every use.
* State is persisted to a JSON file so a restart doesn't force reconnecting. Tokens are
  stored only as SHA-256 hashes.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    TokenError,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

log = logging.getLogger("config_files_mcp.auth")

ACCESS_TTL = 3600
REFRESH_TTL = 90 * 24 * 3600
CODE_TTL = 300
PENDING_TTL = 600
SCOPE = "files:read"


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class _Pending:
    client_id: str
    client_name: str
    params: AuthorizationParams
    created: float = field(default_factory=time.time)


class PasswordOAuthProvider:
    def __init__(self, public_url: str, password: str, state_file: Path, allowed_redirect_hosts: list[str]):
        if len(password) < 12:
            raise ValueError("password must be at least 12 characters")
        self.public_url = public_url.rstrip("/")
        self._password = password
        self._state_file = state_file
        self._allowed_hosts = {h.lower() for h in allowed_redirect_hosts}
        self._pending: dict[str, _Pending] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = asyncio.Lock()
        self._clients: dict[str, dict] = {}
        self._access: dict[str, dict] = {}  # sha256(token) -> AccessToken dict
        self._refresh: dict[str, dict] = {}  # sha256(token) -> RefreshToken dict
        self._load()

    # ---------- persistence ----------

    def _load(self) -> None:
        if not self._state_file.exists():
            return
        try:
            data = json.loads(self._state_file.read_text())
        except (OSError, ValueError):
            log.warning("could not read %s; starting with no clients", self._state_file)
            return
        # A password change invalidates every existing grant.
        if data.get("password_hash") != _h(self._password):
            log.info("password changed since last start; existing connections were signed out")
            self._clients = data.get("clients", {})
            return
        self._clients = data.get("clients", {})
        now = time.time()
        self._access = {k: v for k, v in data.get("access", {}).items() if (v.get("expires_at") or 0) > now}
        self._refresh = {k: v for k, v in data.get("refresh", {}).items() if (v.get("expires_at") or 0) > now}

    def _save(self) -> None:
        data = {
            "password_hash": _h(self._password),
            "clients": self._clients,
            "access": self._access,
            "refresh": self._refresh,
        }
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.chmod(tmp, 0o600)
        tmp.replace(self._state_file)

    # ---------- clients ----------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        d = self._clients.get(client_id)
        return OAuthClientInformationFull.model_validate(d) if d else None

    def _redirect_allowed(self, uri: str) -> bool:
        u = urlparse(uri)
        host = (u.hostname or "").lower()
        if host in ("localhost", "127.0.0.1", "::1"):
            return u.scheme == "http" and host in self._allowed_hosts
        return u.scheme == "https" and host in self._allowed_hosts

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        bad = [u for u in uris if not self._redirect_allowed(u)]
        if bad:
            log.warning("refused client registration with redirect URIs %s", bad)
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="This server only accepts redirect URIs on: " + ", ".join(sorted(self._allowed_hosts)),
            )
        async with self._lock:
            # Cap stored registrations so open DCR can't fill the disk.
            if len(self._clients) >= 200:
                oldest = sorted(self._clients, key=lambda k: self._clients[k].get("client_id_issued_at") or 0)
                for k in oldest[:50]:
                    self._clients.pop(k, None)
            self._clients[client_info.client_id] = client_info.model_dump(mode="json", exclude_none=True)
            self._save()
        log.info("registered client %s (%s)", client_info.client_id, client_info.client_name)

    # ---------- authorization ----------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        now = time.time()
        for k in [k for k, p in self._pending.items() if now - p.created > PENDING_TTL]:
            self._pending.pop(k, None)
        req_id = secrets.token_urlsafe(24)
        self._pending[req_id] = _Pending(client.client_id, client.client_name or "an MCP client", params)
        return f"{self.public_url}/login?req={req_id}"

    def _login_page(self, req_id: str, p: _Pending, error: str = "") -> HTMLResponse:
        redirect_host = urlparse(str(p.params.redirect_uri)).hostname or "?"
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        body = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Home Assistant config files: sign in</title>
<style>body{{font-family:system-ui,sans-serif;max-width:26rem;margin:4rem auto;padding:0 1rem;color:#222}}
input,button{{font-size:1rem;padding:.6rem;width:100%;box-sizing:border-box;margin-top:.5rem}}
button{{background:#03a9f4;color:#fff;border:0;border-radius:4px;cursor:pointer}}
.err{{color:#b00020}} code{{background:#f2f2f2;padding:0 .25rem}}</style></head><body>
<h2>Access to Home Assistant config files</h2>
<p><b>{html.escape(p.client_name)}</b> is asking to read files in your <code>/config</code> folder.
After you sign in you'll be sent back to <b>{html.escape(redirect_host)}</b>.</p>
<p>Files on the deny list (such as <code>secrets.yaml</code>) stay hidden. Nothing can be changed.</p>
{err}
<form method="post" action="{self.public_url}/login">
<input type="hidden" name="req" value="{html.escape(req_id)}">
<input type="password" name="password" placeholder="Password" autofocus required autocomplete="current-password">
<button type="submit">Allow read access</button></form></body></html>"""
        return HTMLResponse(body, headers={"X-Frame-Options": "DENY", "Cache-Control": "no-store",
                                           "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"})

    def _locked_out(self, ip: str) -> bool:
        now = time.time()
        recent = [t for t in self._failures.get(ip, []) if now - t < 900]
        self._failures[ip] = recent
        return len(recent) >= 5

    async def login_get(self, request: Request) -> Response:
        req_id = request.query_params.get("req", "")
        p = self._pending.get(req_id)
        if not p:
            return HTMLResponse("<p>This sign-in link has expired. Start the connection again from Claude.</p>", 400)
        return self._login_page(req_id, p)

    async def login_post(self, request: Request) -> Response:
        form = await request.form()
        req_id = str(form.get("req", ""))
        password = str(form.get("password", ""))
        ip = request.client.host if request.client else "?"
        # Trust X-Forwarded-For only from the internal Supervisor network (the HA bridge).
        if ip.startswith("172.30.") or ip in ("127.0.0.1", "::1"):
            ip = (request.headers.get("x-forwarded-for") or ip).split(",")[-1].strip()
        p = self._pending.get(req_id)
        if not p:
            return HTMLResponse("<p>This sign-in link has expired. Start the connection again from Claude.</p>", 400)
        if self._locked_out(ip):
            log.warning("login locked out for %s", ip)
            return self._login_page(req_id, p, "Too many failed attempts. Try again in 15 minutes.")
        if not hmac.compare_digest(password.encode(), self._password.encode()):
            self._failures.setdefault(ip, []).append(time.time())
            log.warning("failed login from %s", ip)
            await asyncio.sleep(1)
            return self._login_page(req_id, p, "Wrong password.")
        self._pending.pop(req_id, None)
        self._failures.pop(ip, None)
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=[SCOPE],
            expires_at=time.time() + CODE_TTL,
            client_id=p.client_id,
            code_challenge=p.params.code_challenge,
            redirect_uri=p.params.redirect_uri,
            redirect_uri_provided_explicitly=p.params.redirect_uri_provided_explicitly,
            resource=p.params.resource,
            subject="owner",
        )
        log.info("granted access to client %s", p.client_id)
        return RedirectResponse(construct_redirect_uri(str(p.params.redirect_uri), code=code, state=p.params.state), 302)

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        c = self._codes.get(authorization_code)
        if not c or c.client_id != client.client_id:
            return None
        if c.expires_at < time.time():
            self._codes.pop(authorization_code, None)
            return None
        return c

    async def _issue(self, client_id: str, resource: str | None) -> OAuthToken:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = int(time.time())
        self._access[_h(access)] = AccessToken(token="", client_id=client_id, scopes=[SCOPE],
                                               expires_at=now + ACCESS_TTL, resource=resource, subject="owner").model_dump()
        self._refresh[_h(refresh)] = RefreshToken(token="", client_id=client_id, scopes=[SCOPE],
                                                  expires_at=now + REFRESH_TTL, resource=resource, subject="owner").model_dump()
        self._save()
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL, refresh_token=refresh, scope=SCOPE)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        async with self._lock:
            if self._codes.pop(authorization_code.code, None) is None:
                raise TokenError(error="invalid_grant", error_description="code already used")
            return await self._issue(client.client_id, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        d = self._refresh.get(_h(refresh_token))
        if not d or d["client_id"] != client.client_id or (d.get("expires_at") or 0) < time.time():
            return None
        return RefreshToken(**{**d, "token": refresh_token})

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        async with self._lock:
            self._refresh.pop(_h(refresh_token.token), None)  # rotate
            return await self._issue(client.client_id, refresh_token.resource)

    async def load_access_token(self, token: str) -> AccessToken | None:
        d = self._access.get(_h(token))
        if not d or (d.get("expires_at") or 0) < time.time():
            return None
        return AccessToken(**{**d, "token": token})

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        async with self._lock:
            self._access.pop(_h(token.token), None)
            self._refresh.pop(_h(token.token), None)
            self._save()
