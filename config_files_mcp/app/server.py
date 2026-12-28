"""MCP server for Home Assistant's /config directory: read anywhere allowed, write only to a few folders.

Settings come from /data/options.json when run as a Home Assistant app, otherwise
from environment variables (see README).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from pathlib import Path

import httpx
import uvicorn
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from auth import SCOPE, PasswordOAuthProvider
from files import DEFAULT_DENY_PATTERNS, PolicyError, Sandbox
from github_install import install as github_install
from inventory import Inventory
from tb_engine import ThreatBoard
from writes import DEFAULT_BACKUP_DIR, DEFAULT_WRITE_DIRS, DEFAULT_WRITE_EXTENSIONS, Writer

log = logging.getLogger("config_files_mcp")


def load_settings() -> dict:
    opts: dict = {}
    options_file = Path(os.environ.get("OPTIONS_FILE", "/data/options.json"))
    if options_file.exists():
        opts = json.loads(options_file.read_text())

    def pick(key: str, env: str, default=None):
        v = opts.get(key)
        if v in (None, "", []):
            v = os.environ.get(env, default)
        return v

    deny = opts.get("deny_patterns")
    if not deny:
        env_deny = os.environ.get("DENY_PATTERNS")
        deny = [p for p in env_deny.split(",")] if env_deny else DEFAULT_DENY_PATTERNS
    redirect_hosts = opts.get("allowed_redirect_hosts")
    if not redirect_hosts:
        env_hosts = os.environ.get("ALLOWED_REDIRECT_HOSTS")
        redirect_hosts = env_hosts.split(",") if env_hosts else ["claude.ai", "localhost", "127.0.0.1"]

    write_enabled = opts.get("write_enabled")
    if write_enabled is None:
        write_enabled = os.environ.get("WRITE_ENABLED", "false").lower() in ("1", "true", "yes")
    write_dirs = opts.get("write_dirs") or (
        os.environ["WRITE_DIRS"].split(",") if os.environ.get("WRITE_DIRS") else DEFAULT_WRITE_DIRS
    )
    write_exts = opts.get("write_extensions") or (
        os.environ["WRITE_EXTENSIONS"].split(",") if os.environ.get("WRITE_EXTENSIONS") else DEFAULT_WRITE_EXTENSIONS
    )

    default_root = "/homeassistant" if Path("/homeassistant").is_dir() else "/config"
    return {
        "root": pick("config_root", "CONFIG_ROOT", default_root),
        "public_url": (pick("public_url", "PUBLIC_URL", "") or "").rstrip("/"),
        "password": pick("password", "MCP_PASSWORD", "") or "",
        "deny": deny,
        "redirect_hosts": redirect_hosts,
        "max_file_bytes": int(pick("max_file_kb", "MAX_FILE_KB", 1024)) * 1024,
        "state_dir": Path(os.environ.get("STATE_DIR", "/data")),
        "port": int(os.environ.get("PORT", 8099)),
        "log_level": str(pick("log_level", "LOG_LEVEL", "info")).upper(),
        "write_enabled": bool(write_enabled),
        "write_dirs": write_dirs,
        "write_extensions": write_exts,
        "backup_dir": pick("backup_dir", "BACKUP_DIR", DEFAULT_BACKUP_DIR),
        "github_owner": (opts.get("github_owner") or os.environ.get("GITHUB_OWNER", "")).strip(),
        "supervisor_token": os.environ.get("SUPERVISOR_TOKEN", ""),
        # Threat Board (vulnerability watch), added in 0.3.0
        "tb_enabled": opts.get("threat_board_enabled", True) is not False,
        "tb_interval_hours": opts.get("threat_board_interval_hours") or 6,
        "tb_nvd_api_key": opts.get("threat_board_nvd_api_key") or "",
        "tb_inventory_file": opts.get("threat_board_inventory_file") or "dashboards/threat_board_inventory.yaml",
        # Device inventory (live network map), added in 0.5.0
        "inv_enabled": opts.get("device_inventory_enabled", True) is not False,
        "inv_file": opts.get("device_inventory_file") or "dashboards/device_inventory.yaml",
        "unifi_host": pick("unifi_host", "UNIFI_HOST", "") or "",
        "unifi_username": pick("unifi_username", "UNIFI_USERNAME", "") or "",
        "unifi_password": pick("unifi_password", "UNIFI_PASSWORD", "") or "",
        "unifi_site": opts.get("unifi_site") or "default",
    }


READ_INSTRUCTIONS = """\
Access to the Home Assistant configuration directory (/config).
Paths are relative to /config, e.g. 'configuration.yaml' or 'packages/lights.yaml'.
Start with list_directory, then read_file. Use search_files to find where an entity,
integration or service is referenced. Some files (like secrets.yaml) are hidden by
the server's deny list; values written as `!secret name` live there and can't be read."""

READ_ONLY_NOTE = "\nNothing can be written or changed through this server."

WRITE_NOTE = """
write_file can create or replace YAML files, but only inside: {dirs}.
Before calling it, show the user the full file and the target path in the conversation and
get their explicit yes; the user also approves each write_file call in Claude's prompt.
To replace an existing file, read it first and pass overwrite=true with the sha256 that
read_file returned. The old version is kept under {backup}/. Nothing can be deleted.
install_from_github does the same for files already in the owner's GitHub repository
(at config/<path>), without resending their content. Use it for large files.
After writing, run check_config and tell the user whether a reload or restart is needed;
never restart Home Assistant yourself."""


class GitHubFile(BaseModel):
    path: str = Field(description="Where it goes, relative to /config. In the repository it must be at config/<path>.")
    url: str = Field(description="Short-lived raw.githubusercontent.com link (download_url from GitHub's contents API).")
    sha256: str = Field(description="sha256 of the file in the repository.")
    replaces_sha256: str = Field("", description="For an existing file: its current sha256 from read_file. Empty = new file.")


RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False)
INSTALL = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True)
CHECK = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def build(settings: dict):
    sandbox = Sandbox(settings["root"], settings["deny"], settings["max_file_bytes"])
    writer = (
        Writer(sandbox, settings["write_dirs"], settings["write_extensions"], settings["backup_dir"])
        if settings["write_enabled"] else None
    )
    public_url = settings["public_url"]
    if not public_url:
        raise SystemExit("public_url is required (the HTTPS address Claude will use, without /mcp)")
    if not settings["password"]:
        raise SystemExit("password is required")
    settings["state_dir"].mkdir(parents=True, exist_ok=True)
    provider = PasswordOAuthProvider(
        public_url=public_url,
        password=settings["password"],
        state_file=settings["state_dir"] / "oauth_state.json",
        allowed_redirect_hosts=settings["redirect_hosts"],
    )

    server = MCPServer(
        name="ha-config-files",
        title="Home Assistant config files" + ("" if writer else " (read-only)"),
        instructions=READ_INSTRUCTIONS
        + (WRITE_NOTE.format(dirs=", ".join(d + "/" for d in writer.write_dirs), backup=writer.backup_rel)
           if writer else READ_ONLY_NOTE),
        version="0.5.0",
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=public_url,
            resource_server_url=f"{public_url}/mcp",
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=[SCOPE],
            validate_token_resource=False,
        ),
        log_level=settings["log_level"],
    )

    def guarded(fn, *args):
        try:
            return fn(*args)
        except PolicyError as e:
            return {"error": str(e)}

    @server.tool(annotations=RO)
    def list_directory(path: str = ".", recursive: bool = False, max_entries: int = 500) -> dict:
        """List files and folders under a path in /config (relative, default '.').

        Set recursive=true to walk subfolders. Entries hidden by the deny list are counted
        in hidden_by_policy but not shown."""
        return guarded(sandbox.list_dir, path, recursive, max(1, min(max_entries, 5000)))

    @server.tool(annotations=RO)
    def read_file(path: str, start_line: int = 1, max_lines: int = 2000) -> dict:
        """Read a text file in /config, with line numbers.

        For long files, page with start_line; 'more' is true when lines remain."""
        return guarded(sandbox.read, path, start_line, max(1, min(max_lines, 5000)))

    @server.tool(annotations=RO)
    def search_files(
        query: str,
        path: str = ".",
        glob: str = "*.yaml",
        regex: bool = False,
        case_sensitive: bool = False,
        max_results: int = 200,
    ) -> dict:
        """Search text files under a path in /config for a string (or regex=true for a regular expression).

        glob filters file names (default '*.yaml'; use '*' for all text files)."""
        return guarded(sandbox.search, query, path, glob, regex, case_sensitive, max(1, min(max_results, 1000)))

    @server.tool(annotations=RO)
    def file_info(path: str) -> dict:
        """Size, type and last-modified time of a file or folder in /config."""
        return guarded(sandbox.info, path)

    if writer:
        @server.tool(annotations=WRITE)
        def write_file(path: str, content: str, overwrite: bool = False, expected_sha256: str = "") -> dict:
            """Create or replace a YAML file in an allowed /config folder (see server instructions).

            Only call this after the user has seen the full content and target path and said yes.
            New files: overwrite=false. Replacing a file: overwrite=true and expected_sha256 from
            read_file. The content must be valid YAML. The previous version is backed up."""
            result = guarded(writer.write, path, content, overwrite, expected_sha256 or None)
            if "error" not in result:
                log.info("write_file %s: %s (%s bytes)", result["path"], result["status"], result["bytes"])
            else:
                log.warning("write_file %s refused: %s", path, result["error"])
            return result

        if settings["github_owner"]:
            @server.tool(annotations=INSTALL)
            async def install_from_github(files: list[GitHubFile]) -> dict:
                """Copy YAML files from the owner's GitHub repository into allowed /config folders.

                Only call this after the user has seen the files (or their diff) and target paths and
                said yes. All files are downloaded and checked first; if any check fails, nothing is
                written. The previous versions are backed up."""
                try:
                    result = await github_install(writer, settings["github_owner"], [f.model_dump() for f in files])
                except PolicyError as e:
                    result = {"error": str(e)}
                if "error" in result:
                    log.warning("install_from_github refused: %s", result["error"])
                for f in result.get("files", result.get("written_before_stop", [])):
                    log.info("install_from_github %s: %s from %s", f["path"], f["status"], f["source"])
                return result

        @server.tool(annotations=CHECK)
        async def check_config() -> dict:
            """Run Home Assistant's configuration check (the same as Developer tools > Check configuration).

            Does not reload or restart anything."""
            token = settings["supervisor_token"]
            if not token:
                return {"error": "No Supervisor token; check_config only works when running as a Home Assistant app."}
            try:
                async with httpx.AsyncClient(timeout=120) as client:
                    r = await client.post(
                        "http://supervisor/core/api/config/core/check_config",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                r.raise_for_status()
                data = r.json()
            except (httpx.HTTPError, ValueError) as e:
                return {"error": f"Config check failed to run: {e}"}
            return {"result": data.get("result"), "errors": data.get("errors"), "warnings": data.get("warnings")}

    board = settings.get("_board")
    if board:
        def on_board(coro):
            return asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coro, settings["_board_loop"]))

        @server.tool(annotations=CHECK)
        def threat_board_status() -> dict:
            """Latest Threat Board results: feeds, counts, and every tracked item with its open CVEs."""
            return board.last or {"status": "first sweep not finished yet"}

        @server.tool(annotations=CHECK)
        async def threat_board_scan() -> dict:
            """Re-read installed versions and re-check them against cached feeds now (no HA restart)."""
            return await on_board(board.sweep(refresh_feeds=False))

    @server.custom_route("/login", methods=["GET"])
    async def login_get(request: Request) -> Response:
        return await provider.login_get(request)

    @server.custom_route("/login", methods=["POST"])
    async def login_post(request: Request) -> Response:
        return await provider.login_post(request)

    @server.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    return server, sandbox


def main() -> None:
    settings = load_settings()
    logging.basicConfig(level=settings["log_level"], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if settings["tb_enabled"]:
        # The Threat Board runs on its own thread and event loop so a slow feed never blocks MCP.
        board = ThreatBoard(settings)
        loop = asyncio.new_event_loop()
        threading.Thread(target=lambda: loop.run_until_complete(board.run()), name="threat_board",
                         daemon=True).start()
        settings["_board"], settings["_board_loop"] = board, loop
        log.info("Threat Board on: sweep every %s h", settings["tb_interval_hours"])
    if settings["inv_enabled"] and settings["supervisor_token"]:
        # Own thread too: the inventory polls every few seconds while its page is open.
        inv = Inventory(settings)
        threading.Thread(target=lambda: asyncio.run(inv.run()), name="device_inventory", daemon=True).start()
        log.info("Device inventory on%s", "" if inv.unifi.configured else " (no UniFi login set yet)")
    server, sandbox = build(settings)
    if settings["write_enabled"]:
        log.info("serving %s at %s/mcp; writes allowed in: %s", sandbox.root, settings["public_url"],
                 ", ".join(settings["write_dirs"]))
    else:
        log.info("serving %s read-only at %s/mcp", sandbox.root, settings["public_url"])
    log.info("deny list: %s", ", ".join(sandbox.deny_patterns))
    app = server.streamable_http_app(host="0.0.0.0", stateless_http=True, json_response=True)
    uvicorn.run(app, host="0.0.0.0", port=settings["port"], proxy_headers=True, forwarded_allow_ips="*",
                log_level=settings["log_level"].lower())


if __name__ == "__main__":
    main()
