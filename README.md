# ha-config-mcp

A Home Assistant **app** that serves an MCP server over your `/config` folder, so Claude
(claude.ai, Desktop, mobile, Claude Code) can read your YAML, automations, packages,
blueprints and custom components as a remote connector, and write YAML files into a few
allowed folders when you approve each write.

- Writes are limited to `write_dirs` (default `packages/`, `automations/`, `dashboards/`),
  YAML only, never on the deny list. Replacing a file needs its current hash and makes a
  backup first. Nothing is ever deleted. Set `write_enabled: false` for read-only.
- Sensitive files hidden by default: `secrets.yaml`, `.storage/`, databases, keys.
- Built-in OAuth with a single password, which is what Claude custom connectors expect.
  Sign in once; tokens refresh on their own.
- Works over Nabu Casa: the bridge integration in `custom_components/config_files_mcp` serves
  it at `https://<your-ha>/api/config_files_mcp/mcp` and forwards to the app.

See [config_files_mcp/DOCS.md](config_files_mcp/DOCS.md) for setup.

## Layout

- `repository.yaml` + `config_files_mcp/`: the app. Add this repository's URL under
  **Settings → Apps → Install app → menu → Repositories** to install and update it.
- `custom_components/config_files_mcp/`: the bridge integration. Copy it into
  `/config/custom_components/`. (`hacs.json` also lets the Marketplace install it.)

## Run without the Supervisor (Container / Core installs)

```sh
docker build -t ha-config-mcp config_files_mcp
docker run -d --name ha-config-mcp -p 8099:8099 \
  -v /path/to/ha/config:/config -v ha-config-mcp-data:/data \
  -e PUBLIC_URL=https://ha-files.example.com -e MCP_PASSWORD='a long password' \
  ha-config-mcp
```

Other env vars: `DENY_PATTERNS` (comma-separated), `MAX_FILE_KB`, `ALLOWED_REDIRECT_HOSTS`,
`LOG_LEVEL`, `PORT`, `WRITE_ENABLED`, `WRITE_DIRS`, `WRITE_EXTENSIONS`, `BACKUP_DIR`.

## Development

```sh
pip install -r config_files_mcp/requirements.txt pytest
pytest tests
```
