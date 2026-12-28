# Config Files MCP

Lets Claude read the files in your Home Assistant `/config` folder through a remote MCP
connector, and, when you approve it, write YAML files into a few folders you choose
(by default `packages/`, `automations/` and `dashboards/`).

Version 0.2.0 added writing. Set `write_enabled` to `false` to go back to read-only.
Version 0.3.0 added the **Threat Board** vulnerability watch (see below). Set
`threat_board_enabled` to `false` to turn it off.

## What Claude can do

| Tool | What it does | Suggested Claude setting |
| --- | --- | --- |
| `list_directory` | List files and folders (optionally recursive) | Always allow |
| `read_file` | Read a text file with line numbers, paged for long files | Always allow |
| `search_files` | Find a string or regex across files (default `*.yaml`) | Always allow |
| `file_info` | Size, type and modified time | Always allow |
| `write_file` | Create or replace a YAML file in an allowed folder | **Needs approval** |
| `install_from_github` | Copy YAML files from your own GitHub repository into an allowed folder | **Needs approval** |
| `check_config` | Run Home Assistant's config check (no reload, no restart) | Always allow |

## How writing works

1. Claude shows you the full file and where it will go, and asks whether to save it.
2. If you say yes, Claude calls `write_file`. With the tool set to **Needs approval**, Claude
   shows you an Approve / Deny prompt with the path and contents. Nothing is written until
   you approve.
3. Claude runs `check_config` and tells you whether to reload or restart. Claude can't restart
   Home Assistant; that stays with you.

**From GitHub (0.7.0).** For files already in your repository (kept at `config/<path>`),
`install_from_github` does step 2 for several files with one approval. Claude passes a
short-lived download link per file, so the app needs no GitHub key. Links must be in the
`github_owner` account, the file must match the checksum in the request, and everything is
checked before the first file is written. An empty `github_owner` turns the tool off.

The app enforces these limits itself:

- **Folders:** only inside `write_dirs` (default `packages`, `automations`, `dashboards`),
  including subfolders. `configuration.yaml`, `custom_components` and everything else
  can't be written.
- **File types:** only `write_extensions` (default `.yaml`, `.yml`), and the content must
  be valid YAML. Tags such as `!secret` and `!include` are fine.
- **Protected files:** never anything on the deny list, never a hidden file, never through
  a symlink, never outside `/config`.
- **Replacing a file:** this needs an explicit `overwrite` plus the file's current hash. If the
  file changed since Claude last read it, the write is refused. The previous version is first
  copied to `/config/.config_files_mcp_backups/<date-time>/<same path>`.
- **No deleting or renaming:** the app has no tool for either.
- Writes are atomic, so Home Assistant never sees a half-written file. Every write is
  recorded on the app's **Log** tab.

### Why the app now needs more access

- `/config` is mounted read-write instead of read-only. That's the only way the app can
  save files. The folder and file rules above are what limit it.
- `homeassistant_api: true` lets the app call Home Assistant's own "check configuration"
  endpoint for `check_config`. Since 0.3.0 the Threat Board also uses it to write its
  `sensor.threat_board*` states, fire `threat_board_new_kev`, and listen for the
  `threat_board_action` event (see below). It calls nothing else in Home Assistant.

## What stays hidden

Anything matching `deny_patterns` is invisible: it doesn't show in listings or searches and
can't be read, including through symlinks. A pattern without `/` matches any file or folder
name anywhere (so `secrets.yaml` also hides `esphome/secrets.yaml`). A pattern with `/` matches
that path from the top of `/config` (e.g. `custom_components/foo`). Matching ignores case.

The defaults hide `secrets.yaml`, `.storage/` (auth tokens, integration credentials), `.cloud/`,
`.ssh/`, `.git/`, `.env`, databases (`*.db`, `*.sqlite*`), and key/certificate files.

## Setup on HA OS with Nabu Casa (Home Assistant 2026.11 or later)

There are two pieces: this **app** (does the work, sees `/config`) and a tiny
**bridge integration** that makes it reachable at your normal Home Assistant address, so
Claude can connect through your Nabu Casa URL. No domain, port forwarding or tunnel needed.

### 1. Install the app

1. Go to **Settings → Apps → Install app**. In the top-right menu select **Repositories**,
   add `https://github.com/rehartr/ha-config-mcp` and close the dialog.
2. Refresh the page, find **Config Files MCP** and select **Install**. New versions show up
   later as an **Update** button.

   (Or copy the `config_files_mcp` folder into the `local_apps` share and install it from
   **Local apps**. A local copy and the repository copy count as two different apps.)
3. On the **Configuration** tab set:
   - `public_url`: your Nabu Casa URL plus `/api/config_files_mcp`, e.g.
     `https://abcd1234.ui.nabu.casa/api/config_files_mcp`
     (find the URL under **Settings → Home Assistant Cloud → Remote Control**).
   - `password`: at least 12 characters. You type it once when connecting Claude.
   - `deny_patterns`: leave the defaults unless you want to hide more.

   Select **Save**.
4. On the **Info** tab, select **Start**. The **Log** tab should say
   `serving /homeassistant` (and list the folders it may write to).

If the app doesn't show up, hard-refresh the browser and check
**Settings → System → Logs → Supervisor** for errors.

### 2. Install the bridge integration

Install the integration by hand (or through the Marketplace, see below):

1. Copy the `custom_components/config_files_mcp` folder into the `config` share, so you have
   `config/custom_components/config_files_mcp/manifest.json`.
2. Restart Home Assistant (**Settings → System →** power icon **→ Restart Home Assistant**).
3. Go to **Settings → Devices & services → Add integration** and pick
   **Config Files MCP bridge**. Leave the app URL as it is; it finds the app on its own and
   checks it's running before saving. If it can't, copy the hostname from the app's
   **Info** tab into the URL (`http://<hostname>:8099`).
4. Open `https://abcd1234.ui.nabu.casa/api/config_files_mcp/health` in a browser.
   It should say `{"status":"ok"}`.

The bridge only forwards requests. It never reads `/config` itself and never forwards your
Home Assistant cookies or login to the app.

The included `hacs.json` also lets the Marketplace install and update the bridge from this
repository (**Settings → Marketplace → Add from link**).

### 3. Add the connector in Claude

Go to **Settings → Connectors → Add custom connector** in Claude, with the URL
`https://abcd1234.ui.nabu.casa/api/config_files_mcp/mcp`. Leave the OAuth fields empty.
Claude opens a sign-in page; enter the app password. Then, in the connector's tool
permissions, set `write_file` and `install_from_github` to **Needs approval** and the other tools to **Always allow**.

You stay signed in: access tokens refresh automatically and the refresh token rolls forward
on every use (it expires only after 90 days without use). Changing the app password signs
out every connected client.

### Alternative: your own domain

If you'd rather not go through Home Assistant, enable the app's port 8099 on its
**Configuration** tab (Network section), put HTTPS in front of it (e.g. a Cloudflare Tunnel),
set `public_url` to that address with no path, and use `<address>/mcp` as the connector URL.
The bridge integration isn't needed then.

## Security notes

- The password page is the only way to get a token. Five wrong passwords from one address
  lock that address out for 15 minutes.
- Only redirect hosts in `allowed_redirect_hosts` (default: claude.ai and localhost for
  Claude Code) can register as clients, so a stranger can't build their own client against it.
- Tokens are stored hashed in the app's private `/data` folder.
- The app's own port is off by default; traffic arrives only through Home Assistant.

## Updating from 0.1.x

1. Replace the `config_files_mcp` folder in the `local_apps` share with the new one.
2. Go to **Settings → Apps → Install app**. In the top-right menu select **Check for updates**,
   then open the app and select **Update** (or **Rebuild** if no update is offered).
3. Your password, URL and deny list are kept. The new write options appear on the
   **Configuration** tab with their defaults. Start the app and check the **Log** tab.
4. In Claude's connector settings, set `write_file` to **Needs approval**.

## Threat Board (0.3.0)

Every `threat_board_interval_hours` (default 6, and once at start-up) the app:

1. Reads what is installed from Home Assistant's device registry (inside the app; `.storage`
   stays hidden from Claude) plus your hand-kept `threat_board_inventory_file`
   (default `dashboards/threat_board_inventory.yaml`) for things HA can't see.
2. Checks each version against three public, read-only feeds:
   - CISA Known Exploited Vulnerabilities (`www.cisa.gov`, mirror on `raw.githubusercontent.com`)
   - OSV.dev (`api.osv.dev`): sends only a package name and version, e.g. `zigbee2mqtt 2.14.4`
   - NVD (`services.nvd.nist.gov`): asks by product only; versions are matched in the app
3. Writes `sensor.threat_board` (summary) and `sensor.threat_board_<category>` (items).

Nothing about your home, network or devices is uploaded. Feed data is cached in the app's
`/data/threat_board/` (the first NVD download for Apple products is large, a few MB; after
that only changes are fetched). `threat_board_nvd_api_key` is optional; a free NVD key
only makes sweeps faster.

**Dashboard actions.** The Threat Board dashboard fires `threat_board_action`
(`updated`, `ignore`, `restore`). Home Assistant only lets **admins** fire events, and the app
ignores events that didn't come from a signed-in user. Ignores are kept in
`/data/threat_board/ignores.json` (included in HA backups). An ignored CVE comes back if it
later lands on CISA's exploited list.

**Claude tools.** `threat_board_status` (latest results) and `threat_board_scan` (re-read
versions now, using cached feeds). Both read-only.

## Threat Board additions (0.4.0)

- **Live app versions.** Versions for Core, Supervisor and apps come from HA's `update.*`
  entities (read with the same `homeassistant_api` access), so a rebuilt app no longer shows
  its old version. An app with an update waiting is marked ↑.
- **GitHub security notes.** For known apps the app reads their changelog or GitHub releases
  (`raw.githubusercontent.com`, `api.github.com`, public and unauthenticated) and flags any
  newer release that mentions security, a CVE, a GHSA id or a vulnerability. Upstream GitHub
  security advisories are shown only while an app update is waiting. Cached in
  `/data/threat_board/github.json`.
- **SET VERSION.** Admins can type a version on the dashboard for hand-kept items or any item
  HA reports without a version (`set_version` action). Saved in `/data/threat_board/versions.json`;
  wins over the inventory file.
- **Pi report.** A `threat_board_report` event (fired by a local-only webhook automation) can
  fill hand-kept items by name. It can't ignore CVEs or touch devices HA reports, and is
  accepted at most once every 5 minutes.
- Inventory file `rename:` relabels a device (e.g. `Tesla Powerwall: Tesla Powerwall 3`).
- HomePods UniFi sees but HA's Apple TV integration doesn't are listed (version unknown).
- Tiles count each CVE once, however many devices share it.

**0.4.1:** OSV entries that list no fixed version (all versions affected, e.g. Authentik's Go
module) are dropped when NVD has analyzed that CVE and your version is outside its range.

**0.4.2:** Apple HomeView devices (Marketplace "Apple HomeView" integration) are listed under Home Hubs
and checked like HomePods.

**0.4.3:** Green "UP TO DATE" when a device is on the newest release (HA update entities;
Apple releases from the Mac Admins SOFA feed; the Pi when no Debian security updates wait).
Anything still listed on it has no fix yet. The Pi is checked as Debian: the CVEs its waiting
security updates fix (OSV Debian data). SET VERSION works for devices HA can't read (Powerwall).

**0.4.4:** Ecowitt gateways: the app asks the gateway's local API whether newer firmware exists
(it checks Ecowitt's servers itself), so an up-to-date gateway shows green. The gateway's IP comes
from a UniFi device tracker with "ecowitt" in its name, or set it in the inventory file:
`firmware_check: {Ecowitt GW3000B: 192.168.x.y}` (an IP or a device_tracker entity id).
Devices with no firmware feed at all (e.g. Sofabaton hubs, Tesla Powerwall) get a CONFIRM LATEST
button: after you check the vendor's app, the row stays green for 30 days or until its version changes.

**0.4.5:** Each item also lists the CVE ids beyond the first 25 (`xids`, "bucket:id"), so the
dashboard's tile lists and CVE pop-ups can show every one.

**0.4.6:** Accept risk. An admin can accept the open CVEs on a device it can't fix (for example an
Apple TV model Apple stopped updating). The device shows RISK ACCEPTED and its CVEs stop counting in
the tiles. The app keeps checking: if a newer release the device can install appears, the acceptance
ends and it fires `threat_board_update_available` (`name`, `version`, `new`). A version change or a
CVE turning actively exploited also ends it. Stored in `accepts.json`.

**0.4.7:** New high/critical CVEs fire one `threat_board_new_high` event per sweep (`count`,
`critical`, `systems`, `first`). Each CVE is announced once (`alerted.json`); the first run only
records what is already open. Actively exploited CVEs keep their own alert; accepted-risk devices are skipped.

**0.4.8:** Windows PCs (Companion app or HASS.Agent) appear under Computers & Servers. The OS build
(e.g. 26100.7462) is compared with Microsoft's monthly security updates (MSRC CVRF API, last 4 months):
green when on the newest build for that Windows line, otherwise the CVEs fixed in later builds, with
the KB number. If HA doesn't report the full build, SET VERSION asks for it (Settings > System > About).

**0.4.9:** HASS.Agent PCs read the OS build from any sensor on that PC whose state is the build
(e.g. `26100.7462`), so no SET VERSION is needed. A HASS.Agent PowerShell sensor works:
`(Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' CurrentBuild,UBR) -join '.'`

**0.4.10:** HASS.Agent PCs show as Windows 11/10 (from "Windows NT 10.0.NNNNN") instead of the raw NT string.

**0.4.11:** Windows version reads "Windows 11 · 26300.10251"; the release (e.g. 26H2) is in the row's hover note.

**0.4.12:** Each item carries `since`, the date its current version was first seen (the dashboard's UPDATED column). Versions already present on the first sweep, and newly found devices, are marked `since_base` ("on or before"). Stored in `/data/threat_board/since.json`.

## Device inventory (0.5.0)
Keeps a live list of every connected device in `sensor.device_inventory` (summary),
`sensor.device_inventory_1..n` (the devices), `sensor.device_inventory_live` (rates, only while a
dashboard asks for them) and `sensor.device_inventory_detail` (one device's last hour).

**UniFi login.** In the UniFi console open People > Create New > Create New User, tick Admin, choose
local access only, and give it **View Only** for Network. Put the console's address, the username and
the password in this app's Configuration tab and restart the app. Without a login the inventory shows
only what Home Assistant knows: no addresses, connections or traffic.

- After signing in the app only sends read requests. A wrong password is retried every 5 minutes, not
  constantly, so it can't lock the console.
- The console's self-signed certificate is remembered on first contact. If it ever changes, the app
  stops before sending the password and the dashboard asks an admin to accept the new one.

**Your own names and categories** go in `device_inventory_file` (default
`dashboards/device_inventory.yaml`), re-read on every pass:

```yaml
vlans:
  - {id: 1, name: 'Main', net: '192.0.2.0/24'}
rules:                       # category by name (regular expression)
  - {cat: tv, match: 'TV'}
generic_names: ['iPhone']    # too vague; shown as numbered contacts
devices:
  '00:00:5e:00:53:01': {name: 'Den TV', room: 'Den', also: ['00:00:5e:00:53:02']}
manual:                      # things nothing reports
  - {name: 'Front lock', area: 'Entry', connection: matter, parent: home, cats: [matter]}
```

Offline devices are kept for 30 days. The dashboard sends requests as `device_inventory_action` events
(`watch`, `detail`, `rename`, `reclassify`, `remove`, `restore`, `set_version`, `trust_cert`); Home
Assistant only lets admins fire events.
These sensors change often, so exclude `sensor.device_inventory*` from the recorder.

**Removing a device (0.6.0).** `remove` answers in `sensor.device_inventory_remove`. If anything uses the
device, the answer is `confirm` with the list, and nothing has changed yet; sending the same request with
that answer's token goes ahead. The app may then edit any YAML file that `configuration.yaml` includes
(this is not limited to `write_dirs`, which only applies to Claude; `write_enabled: false` turns it off).
It only ever takes the removed device out. The previous files are in the backup folder.
