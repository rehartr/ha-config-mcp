"""Expose the Config Files MCP app through Home Assistant's own HTTP server.

Nabu Casa (and any reverse proxy in front of HA) only forwards Home Assistant itself, so
this integration registers a few unauthenticated views and forwards them, unchanged, to the
app on the internal network. All authentication (OAuth + password) and all file access
happen in the app; this code never touches /config.

Forwarded paths (HA path -> app path):
  /api/config_files_mcp/<rest>                                   -> /<rest>
  /.well-known/oauth-protected-resource/api/config_files_mcp/mcp -> same
  /.well-known/oauth-authorization-server/api/config_files_mcp   -> /.well-known/oauth-authorization-server
  /.well-known/openid-configuration/api/config_files_mcp         -> /.well-known/oauth-authorization-server
"""

from __future__ import annotations

import logging

import aiohttp
from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import BASE_PATH, CONF_APP_URL, DOMAIN

_LOGGER = logging.getLogger(__name__)

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade", "host", "content-length", "content-encoding",
}
# Only these request headers reach the app. Notably HA cookies are never forwarded.
FORWARD_REQUEST_HEADERS = {
    "authorization", "content-type", "accept", "mcp-session-id", "mcp-protocol-version",
    "last-event-id", "user-agent",
}
TIMEOUT = aiohttp.ClientTimeout(total=120, sock_connect=10)


async def _forward(hass: HomeAssistant, request: web.Request, target_path: str) -> web.StreamResponse:
    entries = [e for e in hass.config_entries.async_entries(DOMAIN) if e.state is ConfigEntryState.LOADED]
    if not entries:
        return web.json_response({"error": "not configured"}, status=503)
    base = entries[0].data[CONF_APP_URL].rstrip("/")
    url = f"{base}{target_path}"
    headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
    headers["X-Forwarded-For"] = request.remote or ""
    body = await request.read() if request.body_exists else None
    session = async_get_clientsession(hass)
    try:
        async with session.request(
            request.method, url, params=request.query, headers=headers, data=body,
            allow_redirects=False, timeout=TIMEOUT,
        ) as upstream:
            resp_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in HOP_BY_HOP}
            if upstream.content_type == "text/event-stream":
                resp = web.StreamResponse(status=upstream.status, headers=resp_headers)
                await resp.prepare(request)
                async for chunk in upstream.content.iter_any():
                    await resp.write(chunk)
                await resp.write_eof()
                return resp
            data = await upstream.read()
            return web.Response(status=upstream.status, body=data, headers=resp_headers)
    except (aiohttp.ClientError, TimeoutError) as err:
        _LOGGER.warning("Config Files MCP app unreachable at %s: %s", base, err)
        return web.json_response({"error": "app unreachable"}, status=502)


class _BaseView(HomeAssistantView):
    requires_auth = False  # the app does its own OAuth

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass

    def _target(self, request: web.Request) -> str:
        raise NotImplementedError

    async def _handle(self, request: web.Request, **kwargs) -> web.StreamResponse:
        return await _forward(self.hass, request, self._target(request, **kwargs))

    get = post = delete = _handle


class McpProxyView(_BaseView):
    url = BASE_PATH + "/{tail:.*}"
    name = "api:config_files_mcp"

    def _target(self, request, tail: str = "") -> str:
        return "/" + tail


class ProtectedResourceView(_BaseView):
    url = "/.well-known/oauth-protected-resource" + BASE_PATH + "/mcp"
    name = "config_files_mcp:prm"

    def _target(self, request, **kw) -> str:
        return "/.well-known/oauth-protected-resource" + BASE_PATH + "/mcp"


class AuthServerMetadataView(_BaseView):
    url = "/.well-known/oauth-authorization-server" + BASE_PATH
    name = "config_files_mcp:asm"

    def _target(self, request, **kw) -> str:
        return "/.well-known/oauth-authorization-server"


class OidcMetadataView(AuthServerMetadataView):
    url = "/.well-known/openid-configuration" + BASE_PATH
    name = "config_files_mcp:oidc"


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    # Views can't be unregistered from aiohttp, so register them once per HA run.
    if not hass.data.get(DOMAIN):
        for view in (McpProxyView, ProtectedResourceView, AuthServerMetadataView, OidcMetadataView):
            hass.http.register_view(view(hass))
        hass.data[DOMAIN] = True
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    return True
