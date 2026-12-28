# Changelog

Newest first. Home Assistant shows this file in the app's Update dialog.

## 0.7.1 (Dec 28 2026)
- Device inventory: Matter devices paired with Home Assistant are found
  automatically, with their name, room and firmware. Before, they had to be
  listed by hand. One that is linked to a hand-listed entry shows once.

## 0.7.0 (Dec 28 2026)
- New tool `install_from_github`: copies YAML files from your own GitHub
  repository into `packages/`, `automations/` or `dashboards/`, several at once,
  after you approve. No GitHub key is stored in Home Assistant.
- Same limits as `write_file`: allowed folders only, YAML only, backup first,
  nothing deleted. Every file is checked before the first one is written.
- New option `github_owner`: the only GitHub account files can come from. Leave
  it empty to turn the tool off.

## 0.6.0 (Dec 23 2026)
- Device inventory: devices can be reclassified from the dashboard, for
  example from Unidentified to TVs. "Automatic" undoes it.
- Device inventory: devices can be permanently removed from Home Assistant.
  The app first looks for automations, scripts, scenes, groups, the HomeKit
  bridge and dashboards that use the device. If there are any, it changes
  nothing until you confirm a second time.
- On that second yes it also takes the device out of your YAML files where
  that is safe (lists, actions, triggers, scene and HomeKit entries), keeps a
  backup, runs Home Assistant's configuration check and reloads what changed.
  If the check fails, the files are put back and nothing is removed.
  Conditions, templates and dashboards are listed for you to change yourself.
- A device Home Assistant won't delete (still connected, or its integration
  doesn't allow it) is disabled instead. Removed devices stay out if they
  come back, and can be restored from the dashboard.

## 0.5.0 (Dec 21 2026)
- New: live device inventory. Merges Home Assistant's devices with your UniFi
  console and keeps `sensor.device_inventory*` up to date for a dashboard:
  name, room, IP and MAC address, firmware, what each device is connected to
  and how much traffic it carries. Joins, departures and moves are logged.
- New options `unifi_host`, `unifi_username` and `unifi_password`. Use a local,
  view-only UniFi login. The app only reads from UniFi, and remembers the
  console's certificate so the password can't go to anything else.
- Rates refresh every 5 seconds while the dashboard is open, once a minute
  otherwise.
- The app works as before if you leave the new options empty.

## 0.4.12 (Dec 20 2026)
- Threat Board: records the date each device's version was first seen
  (kept in the app's data folder), so the board can show an UPDATED column.

## 0.4.11 (Dec 18 2026)
- Threat Board: Windows PCs show as "Windows 11 · <build>"; the release
  name (for example 26H2) is in the hover note.

## 0.4.10 (Dec 18 2026)
- Threat Board: HASS.Agent PCs show a friendly Windows model name instead
  of the raw "Microsoft Windows NT ..." string.
- Docs: simpler PowerShell command for the HASS.Agent build sensor.

## 0.4.9 (Dec 18 2026)
- Threat Board: reads the Windows build from any sensor on the PC whose
  state looks like a build number (BUILD.UBR), such as a HASS.Agent
  PowerShell sensor. HASS.Agent devices are also matched by identifier.

## 0.4.8 (Dec 18 2026)
- Threat Board: Windows PCs are checked against Microsoft's monthly
  security update feed (MSRC, last four months). A PC on the newest build
  shows green.

## 0.4.7 (Dec 17 2026)
- Threat Board: fires a `threat_board_new_high` event once per sweep for
  new high or critical CVEs (each CVE alerts only once; the first sweep
  after install stays silent). KEV and accepted-risk items are skipped.

## 0.4.6 (Dec 17 2026)
- Threat Board: ACCEPT RISK for CVEs that can't be fixed (for example a
  device the vendor no longer updates). Accepted items stop counting but
  come back if the version changes, a newer installable release appears
  (fires `threat_board_update_available`), or the CVE lands on CISA KEV.

## 0.4.5 (Dec 17 2026)
- Threat Board: sends the full list of CVE ids for each item, used by the
  dashboard's tiles and hover lists.

## 0.4.4 (Dec 17 2026)
- Threat Board: Ecowitt gateways report whether newer firmware exists
  through their local API, so an up-to-date gateway shows green.
- Devices with no public firmware source can be marked CONFIRM LATEST by
  hand; that lasts 30 days or until the version changes.

## 0.4.3 (Dec 17 2026)
- First release from this GitHub repository (installs from Settings >
  Apps > Repositories); bridge integration in `custom_components/`.
- Threat Board: Debian hosts checked against the Debian security tracker
  using the list of waiting security updates a host reports.
- Threat Board: green UP TO DATE when a device runs the newest release,
  using update entities and Apple's SOFA feeds; leftover CVEs with no fix
  yet are tagged NO FIX YET and not counted.
- Threat Board: SET VERSION for devices that report no version.

## Earlier (0.1 to 0.4.2, before this repository)
- 0.4.0 to 0.4.2: Threat Board sweeps (CISA KEV, OSV, NVD), live app
  versions from update entities, a webhook report from other hosts,
  friendlier device names, fewer false positives.
- 0.2.0: `write_file` (YAML only, in packages/, automations/ and
  dashboards/, with automatic backups) and `check_config`.
- 0.1: read-only access to the Home Assistant config folder over MCP,
  with sign-in and a deny list for secrets.
