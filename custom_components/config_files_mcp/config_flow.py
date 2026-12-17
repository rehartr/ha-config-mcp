"""Config flow: one field, the app's internal URL (auto-detected when possible)."""

from __future__ import annotations

import aiohttp
import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import CANDIDATE_APP_URLS, CONF_APP_URL, DEFAULT_APP_URL, DOMAIN


class ConfigFilesMcpFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def _reachable(self, url: str) -> bool:
        try:
            session = async_get_clientsession(self.hass)
            async with session.get(f"{url}/health", timeout=aiohttp.ClientTimeout(total=5)) as r:
                return r.status == 200
        except (aiohttp.ClientError, TimeoutError):
            return False

    async def async_step_user(self, user_input=None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            url = user_input[CONF_APP_URL].rstrip("/")
            tries = [url] + ([u for u in CANDIDATE_APP_URLS if u != url] if url == DEFAULT_APP_URL else [])
            for candidate in tries:
                if await self._reachable(candidate):
                    return self.async_create_entry(title="Config Files MCP bridge", data={CONF_APP_URL: candidate})
            errors["base"] = "cannot_connect"
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required(CONF_APP_URL, default=DEFAULT_APP_URL): str}),
            errors=errors,
        )
