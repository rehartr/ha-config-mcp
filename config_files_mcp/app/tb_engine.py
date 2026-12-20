"""Threat Board engine: what is installed, what is vulnerable, publish to Home Assistant.

Inventory comes from Home Assistant's device registry (read straight from /config/.storage,
inside the app; nothing from .storage is exposed over MCP by this) plus an optional
hand-kept file for things HA can't see (Pi software, Mac mini, NAS).
Results go to HA as sensor.threat_board* states. The dashboard sends back
"ignore / restore / updated" as a `threat_board_action` event, which only admins can fire.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import websockets
import yaml

from tb_feeds import Feeds, vcmp, vtuple
from tb_github import APPS, GitHubNotes

log = logging.getLogger("config_files_mcp.threat_board")

CATEGORIES = [
    ("computers", "Computers & Servers"),
    ("network", "Network Equipment"),
    ("hubs", "Home Hubs & IoT"),
    ("phones", "Phones & Tablets"),
    ("software", "Software"),
]

# How to update, shown in the briefing's recommended action.
HOW = {
    "ha": "Settings > System > Updates",
    "app": "Settings > Apps > the app > Update",
    "unifi": "UniFi app > Devices (or Console settings) > Update",
    "apple_tv": "Settings > System > Software Updates on the device",
    "homepod": "Home app > Home Settings > Software Update",
    "mac": "System Settings > General > Software Update",
    "ios": "Settings > General > Software Update",
    "pi": "on the Pi",
}

# Where to find a version you type in by hand (shown in the SET VERSION box).
FIND = {
    "pihole": "On the Pi: pihole -v (Core)", "pihole_web": "On the Pi: pihole -v (Web)",
    "pihole_ftl": "On the Pi: pihole -v (FTL)", "authentik": "Authentik admin > System > version",
    "caddy": "On the Pi: docker exec caddy caddy version", "nodered": "Node-RED menu > About, or node-red --version",
    "macos": "Apple menu > About This Mac, e.g. 27.2.1", "wd_mycloud": "My Cloud dashboard > Settings > Firmware",
    "pios": "Sent by the Pi's report script (DEBIAN_VERSION_FULL in /etc/os-release)",
    "tesla": "Tesla app > Powerwall > Settings > My Home Info (Version)",
    "windows": "Settings > System > About > OS build (e.g. 26100.7462), or run winver",
}

# Apple TVs Apple left behind at tvOS 26 (no tvOS 27): fixes in 27.x will never reach them.
ATV_EOL = {"apple tv 4", "apple tv hd", "apple tv 4k", "appletv5,3", "appletv6,2"}

# Product profiles. osv = (ecosystem, package); nvd = CPE prefixes; kev = (vendor, product words).
PROFILES: dict[str, dict] = {
    "ha_core": {"osv": ("PyPI", "homeassistant"), "nvd": ["cpe:2.3:a:home-assistant:home-assistant"],
                "kev": ("home assistant", ""), "how": HOW["ha"]},
    "z2m": {"osv": ("npm", "zigbee2mqtt"), "kev": ("koenkk", "zigbee2mqtt"), "how": HOW["app"]},
    "esphome": {"osv": ("PyPI", "esphome"), "how": HOW["app"]},
    "unifi_protect": {"nvd": ["cpe:2.3:a:ui:unifi_protect"], "kev": ("ubiquiti", "protect"),
                      "how": "UniFi Protect > Settings > Control Plane > Updates"},
    "udm": {"nvd": ["cpe:2.3:o:ui:unifi_dream_machine_pro_firmware", "cpe:2.3:o:ui:unifi_os"],
            "kev": ("ubiquiti", "unifi"), "how": HOW["unifi"]},
    "unifi_ap": {"nvd": ["cpe:2.3:o:ui:unifi_uap_firmware"], "kev": ("ubiquiti", "unifi"),
                 "how": HOW["unifi"], "best_effort": True},
    "unifi_switch": {"nvd": ["cpe:2.3:o:ui:unifi_switch_firmware"], "kev": ("ubiquiti", "unifi"),
                     "how": HOW["unifi"], "best_effort": True},
    "tvos": {"nvd": ["cpe:2.3:o:apple:tvos"], "kev": ("apple", ""), "how": HOW["apple_tv"]},
    "homepod": {"nvd": ["cpe:2.3:o:apple:tvos"], "kev": ("apple", ""), "how": HOW["homepod"],
                "best_effort": True, "note": "HomePod software shares tvOS fixes; matched against tvOS."},
    "macos": {"nvd": ["cpe:2.3:o:apple:macos"], "kev": ("apple", ""), "how": HOW["mac"]},
    "ios": {"nvd": ["cpe:2.3:o:apple:iphone_os"], "kev": ("apple", ""), "how": HOW["ios"]},
    "ipados": {"nvd": ["cpe:2.3:o:apple:ipados"], "kev": ("apple", ""), "how": HOW["ios"]},
    "pihole": {"nvd": ["cpe:2.3:a:pi-hole:pi-hole"], "kev": ("pi-hole", ""), "how": "sudo pihole -up on the Pi"},
    "pihole_ftl": {"nvd": ["cpe:2.3:a:pi-hole:ftldns"], "how": "sudo pihole -up on the Pi"},
    "pihole_web": {"nvd": ["cpe:2.3:a:pi-hole:web_interface"], "how": "sudo pihole -up on the Pi"},
    "authentik": {"osv": ("Go", "goauthentik.io"), "nvd": ["cpe:2.3:a:goauthentik:authentik"],
                  "how": "Pull the new authentik image and restart its containers on the Pi"},
    "caddy": {"osv": ("Go", "github.com/caddyserver/caddy/v2"), "how": "Pull the new caddy image on the Pi"},
    "nodered": {"osv": ("npm", "node-red"),
                "how": "Update Node-RED on the Pi (update-nodejs-and-nodered)"},
    "debian": {"how": "On the Pi: sudo apt update && sudo apt full-upgrade"},
    "windows": {"how": "Settings > Windows Update > Check for updates"},
    "wd_mycloud": {"nvd": ["cpe:2.3:o:westerndigital:my_cloud_os_5", "cpe:2.3:o:westerndigital:my_cloud_os"], "kev": ("western digital", "my cloud"),
                   "how": "My Cloud dashboard > Settings > Firmware Update", "best_effort": True},
    "none": {},
}

UNIFI_AP = re.compile(r"^(U6|U7|UAL|UAP|UAPL|UAPA|UAE|UAC|U7UKU|UAPL6|UAL6)", re.I)
UNIFI_SW = re.compile(r"^(US|USL|USW)", re.I)


def _short(name: str) -> str:
    """Drop patch-panel suffixes like ' (PP-22, SP-03)' for display; search still sees them."""
    return re.sub(r"\s*\((PP|SP|Garage|Shop|Server|ISP)[^)]*\)\s*$", "", name or "").strip() or name


def _brand(man: str, model: str, name: str) -> str:
    """Friendly 'Brand Model' names: 'GW3000B' -> 'Ecowitt GW3000B',
    'Powerwall 192.0.2.10' -> 'Tesla Powerwall' (no IP addresses as names)."""
    if man == "Nabu Casa":
        return f"Nabu Casa {model or 'Z-Wave'} stick"
    name = re.sub(r"\s*\d{1,3}(\.\d{1,3}){3}\s*", " ", name or "").strip() or model
    if man.lower().split()[0] not in name.lower():
        name = f"{man} {name}"
    return name


WIN_REL = {"19045": "22H2", "22621": "22H2", "22631": "23H2", "26100": "24H2", "26200": "25H2", "26300": "26H2"}


def _win_ver(major, ubr) -> str:
    """26300, 10251 -> "Windows 11 · 26300.10251" (fits the board's version column)."""
    return f"{'Windows 11' if int(major) >= 22000 else 'Windows 10'} · {major}.{ubr}"


def _is_windows(dom: set, man: str, model: str, name: str, ver: str) -> bool:
    text = f"{man} {model} {ver}".lower()
    if "hass.agent" in text or ("mobile_app" in dom and ("windows" in text or "microsoft" in man.lower()
                                                          or re.match(r"10\.0\.\d{5}", ver))):
        return True
    return False


def classify(dev: dict) -> dict | None:
    """Device registry entry -> board item (or None when it isn't something we track)."""
    ids = [tuple(i) for i in dev.get("identifiers") or []]
    dom = {i[0] for i in ids}
    man = (dev.get("manufacturer") or "").strip()
    model = (dev.get("model") or "").strip()
    name = dev.get("name_by_user") or dev.get("name") or model
    ver = dev.get("sw_version") or ""
    item = {"name": name, "version": ver, "src": "auto"}
    hassio = next((i[1] for i in ids if i[0] == "hassio"), None)
    core_grp = {"cat": "software", "group": "Home Assistant Core", "slug": hassio}
    if hassio:
        if hassio == "core":
            return {**item, **core_grp, "name": "Home Assistant Core", "profile": "ha_core", "lead": True}
        if hassio == "supervisor":
            return {**item, **core_grp, "name": "HA Supervisor", "profile": "none", "how": HOW["ha"]}
        if hassio == "OS":
            return {**item, "name": "Home Assistant PC (HAOS)", "cat": "computers", "profile": "none",
                    "version": f"HAOS {ver}" if ver else "", "how": HOW["ha"]}
        if hassio == "host" or hassio.startswith("mount_"):
            return None
        prof = "z2m" if "zigbee2mqtt" in hassio else "esphome" if hassio.endswith("_esphome") else "none"
        return {**item, **core_grp, "profile": prof, "how": HOW["app"], "raw_version": ver,
                "version": re.sub(r"-\d+$", "", ver) if prof == "z2m" else ver}
    if "upnp" in dom:
        return None  # the router again, seen through UPnP (no version)
    if man.startswith("Ubiquiti"):
        if "unifiprotect" in dom:
            if model.upper().startswith(("UDM", "UNVR", "UCK")):
                # Protect's NVR record carries the Protect app version, not UniFi OS.
                return {**item, "name": "UniFi Protect", "cat": "software", "profile": "unifi_protect"}
            return None
        if model.upper().startswith("UDM"):
            m = model.upper().replace("-", "").replace(" ", "")
            nice = {"UDMPRO": "UniFi Dream Machine Pro", "UDMPROMAX": "UniFi Dream Machine Pro Max",
                    "UDMSE": "UniFi Dream Machine SE"}.get(m, "UniFi Dream Machine")
            return {**item, "name": nice, "cat": "network", "profile": "udm", "product": "UniFi OS"}
        if UNIFI_AP.match(model):
            return {**item, "cat": "network", "profile": "unifi_ap", "group": "Access points"}
        if UNIFI_SW.match(model):
            return {**item, "cat": "network", "profile": "unifi_switch", "group": "Switches"}
        return None
    if "apple_homeview" in dom:
        # Apple HomeView (Marketplace integration); runs Apple's home-hub OS, matched like HomePods.
        return {**item, "cat": "hubs", "profile": "homepod", "model": model or "HomeView",
                "note": "HomeView software shares tvOS fixes; matched against tvOS."}
    if "apple_tv" in dom:
        if "homepod" in model.lower():
            return {**item, "cat": "hubs", "profile": "homepod", "group": "HomePods", "model": model}
        eol = model.lower() in ATV_EOL
        return {**item, "cat": "hubs", "profile": "tvos", "group": "Apple TVs", "model": model, "eol": eol,
                **({"note": "Apple ended updates for this model at tvOS 26 (no tvOS 27)."} if eol else {})}
    if _is_windows(dom, man, f"{model} {' '.join(str(i[-1]) for i in ids)}", name, ver):
        # Windows PC (Companion app or HASS.Agent): checked against Microsoft's monthly updates.
        # Without the full build (e.g. 26100.7462) HA can't tell, so SET VERSION asks for it.
        b = re.search(r"(?<!\d)(\d{5})\.(\d{1,5})(?!\d)", ver)
        major = int(b.group(1)) if b else 0
        nt = re.search(r"10\.0\.(\d{5})", f"{model} {ver}")  # HASS.Agent model: "Microsoft Windows NT 10.0.26300.0"
        major = major or (int(nt.group(1)) if nt else 0)
        return {**item, "cat": "computers", "profile": "windows", "model": "Windows 11" if major >= 22000
                else "Windows 10" if major else ("Windows" if not model or re.search(r"hass|windows nt", model, re.I) else model),
                "version": _win_ver(b.group(1), b.group(2)) if b else "", "find": FIND["windows"]}
    if "mobile_app" in dom and man == "Apple":
        if model.startswith("Mac"):
            return {**item, "cat": "computers", "profile": "macos", "version": f"macOS {ver}", "model": model}
        if model.startswith("iPhone"):
            return {**item, "cat": "phones", "profile": "ios", "version": f"iOS {ver}", "model": model}
        if model.startswith("iPad"):
            return {**item, "cat": "phones", "profile": "ipados", "version": f"iPadOS {ver}", "model": model}
        return None
    if man == "SMLIGHT" or man == "Sofabaton" or man == "Ecowitt" or man == "Tesla" or \
            (man == "Nabu Casa" and "zwave_js" in dom):
        if man == "SMLIGHT":  # "core: v3.4.8 / zigbee: 20261212" -> "v3.4.8 · zb 20261212"
            item["version"] = re.sub(r"core:\s*", "", ver).replace(" / zigbee: ", " · zb ")
        grp = {"group": "Sofabaton hubs"} if man == "Sofabaton" else {}
        if man == "Ecowitt":
            grp["fwcheck"] = "ecowitt"  # the gateway itself knows if newer firmware exists
        if man == "Tesla":
            grp["find"] = FIND["tesla"]
        return {**item, **grp, "cat": "hubs", "profile": "none", "model": model, "name": _brand(man, model, name)}
    return None


class ThreatBoard:
    def __init__(self, settings: dict):
        self.root = Path(settings["root"])
        self.token = settings["supervisor_token"]
        self.hours = float(settings.get("tb_interval_hours") or 6)
        self.inventory_file = settings.get("tb_inventory_file") or "dashboards/threat_board_inventory.yaml"
        self.data = Path(settings["state_dir"]) / "threat_board"
        self.data.mkdir(parents=True, exist_ok=True)
        self.feeds = Feeds(Path(settings["state_dir"]), settings.get("tb_nvd_api_key") or "")
        self.github = GitHubNotes(Path(settings["state_dir"]))
        self.ignores = self._load("ignores.json", {})
        self.versions = self._load("versions.json", {})  # typed on the dashboard or sent by the Pi
        self.seen = self._load("seen.json", {})       # first time each finding was seen
        self.notes: dict[str, str] = {}               # "still on X" notes after "I've updated"
        self.last: dict = {}
        self._lock = asyncio.Lock()
        self._kick = asyncio.Event()
        self._last_report = -1e9
        self.apt = self._load("apt.json", None)        # Pi's waiting Debian security updates
        self.apple: dict = {}                          # current Apple OS releases (SOFA)
        self.confirms = self._load("confirms.json", {})  # "on the latest firmware", confirmed by hand
        self.accepts = self._load("accepts.json", {})    # "accept risk": nothing to do until an update
        self.alerted = self._load("alerted.json", None)  # high/critical CVEs already announced
        self.since = self._load("since.json", {})        # key -> {"v": version, "at": date first seen, "base": True if already there}
        self._states: list = []
        self._fw_hosts: dict = {}

    # ------------------------------------------------------------ storage
    def _load(self, name: str, default):
        p = self.data / name
        try:
            return json.loads(p.read_text()) if p.exists() else default
        except ValueError:
            return default

    def _save(self, name: str, obj) -> None:
        p = self.data / name
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(obj, indent=1))
        tmp.replace(p)

    # ------------------------------------------------------------ inventory
    async def live_versions(self) -> dict[str, tuple[str, str]]:
        """device_id -> (installed, latest) from HA's update.* entities. These are current;
        the registry's sw_version can lag behind (e.g. a rebuilt local app)."""
        if not self.token:
            return {}
        try:
            ents = json.loads((self.root / ".storage/core.entity_registry").read_text())["data"]["entities"]
            dev_all = {e["entity_id"]: e.get("device_id") for e in ents if e.get("device_id")}
            dev_of = {k: v for k, v in dev_all.items() if k.startswith("update.")}
            async with httpx.AsyncClient(timeout=30) as c:
                r = await c.get("http://supervisor/core/api/states", headers={"Authorization": f"Bearer {self.token}"})
                r.raise_for_status()
            out = {}
            self._states = r.json()
            self._dev_states = {}
            for st in self._states:
                if st["entity_id"].startswith("sensor.") and dev_all.get(st["entity_id"]):
                    self._dev_states.setdefault(dev_all[st["entity_id"]], []).append(str(st.get("state") or ""))
                dev = dev_of.get(st["entity_id"])
                a = st.get("attributes") or {}
                if dev and a.get("installed_version"):
                    out[dev] = (str(a["installed_version"]), str(a.get("latest_version") or ""))
            return out
        except Exception as e:  # board still works from the registry
            log.warning("Could not read update entities: %s", e)
            return {}

    def inventory(self, live: dict | None = None) -> list[dict]:
        live = live or {}
        reg = json.loads((self.root / ".storage/core.device_registry").read_text())
        areas = {}
        ap = self.root / ".storage/core.area_registry"
        if ap.exists():
            areas = {a["id"]: a["name"] for a in json.loads(ap.read_text())["data"]["areas"]}
        manual = {}
        mp = self.root / self.inventory_file
        if mp.exists():
            manual = yaml.safe_load(mp.read_text()) or {}
        hide = {h.lower() for h in manual.get("hide", []) or []}
        self._fw_hosts = {str(k).lower(): str(v) for k, v in (manual.get("firmware_check") or {}).items()}
        rename = {str(k).lower(): str(v) for k, v in (manual.get("rename") or {}).items()}
        items = []
        for dev in reg["data"]["devices"]:
            if dev.get("disabled_by"):
                continue
            it = classify(dev)
            if not it or it["name"].lower() in hide:
                continue
            it["name"] = rename.get(it["name"].lower(), it["name"])
            it["key"] = dev["id"]
            it["room"] = areas.get(dev.get("area_id"), "")
            it["area_id"] = dev.get("area_id") or ""
            if dev["id"] in live:  # HA's update entity knows installed + latest
                inst, latest = live[dev["id"]]
                if it.get("slug"):  # HA apps, Core, Supervisor: registry version can lag
                    it["raw_version"] = inst
                    it["version"] = re.sub(r"-\d+$", "", inst) if it["profile"] == "z2m" else inst
                if latest and vcmp(latest, inst) > 0:
                    it["latest"] = latest
                elif latest and vtuple(inst):
                    it["uptodate"] = True
            if it["profile"] == "windows" and not it["version"]:
                # HASS.Agent: a sensor on the PC reporting the OS build (e.g. 26100.7462) fills it in.
                for v in getattr(self, "_dev_states", {}).get(dev["id"], []):
                    b = re.fullmatch(r"\s*(?:10\.0\.)?(\d{5})\.(\d{1,5})\s*", v)
                    if b:
                        it["version"] = _win_ver(b.group(1), b.group(2))
                        if it["model"] in ("Windows", "HASS.Agent", ""):
                            it["model"] = "Windows 11" if int(b.group(1)) >= 22000 else "Windows 10"
                        break
            ov = self.versions.get(dev["id"])
            if not it["version"]:  # e.g. Powerwall: HA doesn't report its firmware
                it["settable"] = True
                if ov:
                    it.update(version=ov["version"], src="manual", confirmed=ov["at"][:10])
            items.append(it)
        items += self._network_only_homepods(reg["data"]["devices"], items, areas, hide, rename)
        auto_names = {i["name"].lower() for i in items}
        for m in manual.get("items", []) or []:
            if not m.get("name") or str(m["name"]).lower() in auto_names:
                continue  # HA reports it itself now (e.g. Companion app on the Mac mini)
            slug = re.sub(r"[^a-z0-9]+", "_", m["name"].lower()).strip("_")
            prof = m.get("profile", "none")
            key = f"manual:{slug}"
            ver, confirmed, src = str(m.get("version") or ""), str(m.get("confirmed", "")), "manual"
            ov = self.versions.get(key)
            if ov:  # dashboard / Pi report wins over the file
                ver, confirmed, src = ov["version"], ov["at"][:10], ov.get("by", "manual")
            if "raspberry" in slug and prof == "none":
                prof = "debian"  # Pi OS = Debian; checked against the Pi's waiting security updates
            find = m.get("hint") or FIND.get(prof) or (FIND["pios"] if "raspberry" in slug else "")
            items.append({
                "key": key, "name": str(m["name"]), "cat": m.get("category", "software"),
                "profile": prof if prof in PROFILES else "none", "version": ver,
                "room": m.get("room", ""), "group": m.get("group"), "src": src, "manual": True,
                "confirmed": confirmed, "note": m.get("note", ""), "find": find,
            })
        self._apply_confirms(items)
        return items

    def _apply_confirms(self, items: list[dict]) -> None:
        """You checked the vendor's app and it says no update: green for 30 days, or until
        the version changes (then the confirmation no longer applies)."""
        now = datetime.now()
        for it in items:
            c = self.confirms.get(it["key"])
            if not c or not it.get("version") or c.get("version") != it["version"]:
                continue
            try:
                age = (now - datetime.fromisoformat(c["at"])).days
            except (KeyError, ValueError):
                continue
            if age <= 30:
                it["uptodate"] = True
                it["conf_at"] = c["at"][:10]
                it["note"] = (it.get("note", "") + f" You confirmed this is the latest firmware on {c['at'][:10]}; "
                              "confirm again after 30 days.").strip()

    def _network_only_homepods(self, devices, items, areas, hide, rename) -> list[dict]:
        """HomePods UniFi sees on the network that aren't in HA's Apple TV integration.
        Listed (version unknown) so the HomePods group is complete. A room's HomePods
        that ARE in the integration cancel out the same number of network sightings."""
        in_ha: dict[str, int] = {}
        for i in items:
            if i.get("group") == "HomePods":
                in_ha[i.get("area_id", "")] = in_ha.get(i.get("area_id", ""), 0) + 1
        out = []
        for dev in devices:
            nm = dev.get("name_by_user") or dev.get("name") or ""
            if dev.get("disabled_by") or dev.get("identifiers") or "homepod" not in nm.lower() \
                    or not (dev.get("manufacturer") or "").startswith("Apple"):
                continue
            area = dev.get("area_id") or ""
            if in_ha.get(area, 0) > 0:
                in_ha[area] -= 1
                continue
            name = rename.get(nm.lower(), re.sub(r"_+", " ", nm).strip())
            if name.lower() in hide or nm.lower() in hide:
                continue
            out.append({"key": dev["id"], "name": name, "version": "", "src": "auto", "cat": "hubs",
                        "profile": "homepod", "group": "HomePods", "room": areas.get(area, ""),
                        "model": "HomePod (network only)", "find": "Not in HA's Apple TV integration, so HA can't "
                        "read its version. Add it: Settings > Devices & services > Apple TV > Add (or Discovered).",
                        "note": "Seen on the network only; add it to HA's Apple TV integration to track its version."})
        return out

    # ------------------------------------------------------------ sweep
    async def sweep(self, refresh_feeds: bool = True) -> dict:
        async with self._lock:
            items = self.inventory(await self.live_versions())
            async with httpx.AsyncClient(follow_redirects=True) as client:
                self.github.status = ""
                if refresh_feeds or not self.feeds.kev:
                    await self.feeds.load_kev(client)
                if refresh_feeds or not self.apple:
                    self.apple = await self.feeds.apple_latest(client, self.hours * 0.9)
                nvd_cache: dict[str, dict] = {}
                for it in items:
                    await self._check(client, it, nvd_cache, 0 if refresh_feeds else 1e9)
                self.github.save()
            self.feeds.status["github"] = self.github.status or "ok"
            return await self._publish(items)

    async def _check(self, client, it: dict, nvd_cache: dict, max_age: float) -> None:
        prof = PROFILES.get(it["profile"], {})
        raw = re.sub(r"^(macOS|iOS|iPadOS|HAOS)\s+", "", it["version"])
        it["cves"] = []
        gh = it.get("slug") in APPS
        has_feed = bool(prof.get("osv") or prof.get("nvd") or gh)
        self._apple_current(it, raw)
        if it.get("fwcheck") == "ecowitt":
            await self._ecowitt_firmware(client, it)
        if it["profile"] == "debian" and raw:
            await self._check_debian(client, it)
            return
        if it["profile"] == "windows":
            await self._check_windows(client, it, max_age)
            return
        if not raw or not vcmp(raw, "0") > 0:
            # Only nag for a version where one would get checked, or that you keep by hand.
            it["status"] = "unknown" if (has_feed or it.get("manual")) else "nofeed"
            return
        if not has_feed:
            it["status"] = "nofeed"
            return
        found: dict[str, dict] = {}
        if gh:
            for f in await self.github.notes(client, it["slug"], it["name"], it.get("raw_version") or raw,
                                             it.get("latest", ""), max_age or self.hours * 0.9):
                found.setdefault(f["id"], f)
        if prof.get("osv"):
            eco, pkg = prof["osv"]
            for f in await self.feeds.osv(client, eco, pkg, raw):
                found.setdefault(f["id"], f)
        nvd_known: set[str] = set()
        nvd_hit: set[str] = set()
        for cpe in prof.get("nvd", []):
            if cpe not in nvd_cache:
                nvd_cache[cpe] = await self.feeds.nvd_product(client, cpe, max_age or self.hours * 0.9)
            nvd_known |= {c for c, v in nvd_cache[cpe].items() if v["m"]}
            for f in self.feeds.nvd_match(nvd_cache[cpe], raw):
                nvd_hit.add(f["id"])
                if f["id"] in found:
                    found[f["id"]]["fixed"] = found[f["id"]]["fixed"] or f["fixed"]
                    if found[f["id"]]["sev"] == "UNKNOWN":
                        found[f["id"]].update(sev=f["sev"], score=f["score"])
                else:
                    found[f["id"]] = f
        # OSV entries with no fix ("every version affected", e.g. Go pseudo-versions for Authentik)
        # are noise when NVD has analyzed the CVE for this product and our version isn't in range.
        for cid in [c for c, f in found.items() if f.get("src") == "OSV" and not f["fixed"]
                    and c in nvd_known and c not in nvd_hit]:
            del found[cid]
        # CISA-listed flaws for this vendor/product that NVD hasn't mapped to versions yet.
        kv = prof.get("kev")
        if kv:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=180)).date().isoformat()
            for cid, k in self.feeds.kev.items():
                if cid in found or cid in nvd_known or k.get("dateAdded", "") < cutoff:
                    continue
                if kv[0] in k["vendorProject"].lower() and kv[1] in k["product"].lower():
                    # NVD already lists affected products for it and ours isn't one: not affected.
                    if await self.feeds.nvd_analyzed(client, cid):
                        continue
                    found[cid] = {"id": cid, "sev": "CHECK", "score": None, "fixed": "", "src": "KEV",
                                  "sum": f"{k['vulnerabilityName']}. NVD hasn't listed the affected versions yet.",
                                  "links": [["Full CVE record (NVD)", f"https://nvd.nist.gov/vuln/detail/{cid}"]],
                                  "verify": True}
        now = datetime.now(timezone.utc).isoformat(timespec="minutes")
        for cid, f in found.items():
            k = self.feeds.kev.get(cid)
            f["kev"] = bool(k)
            if k:
                f["due"] = k.get("dueDate", "")
                f["ransom"] = k.get("knownRansomwareCampaignUse", "") == "Known"
                f["links"].append(["CISA KEV entry",
                                   f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cid}"])
            how = it.get("how") or prof.get("how", "")
            if f.get("note"):
                f["act"] = f"Update the app to {f['fixed']} or later; its release notes mention a security fix ({how})"
            elif f.get("upstream"):
                f["act"] = (f"Upstream security advisory; app update {f['fixed']} is waiting and may include the fix. "
                            f"Check its release notes, then update ({how})")
            elif f.get("verify"):
                f["act"] = f"Check the vendor bulletin for the fixed version and update. {k.get('requiredAction', '')}".strip()
            elif f["fixed"]:
                f["act"] = f"Update to {f['fixed']} or later" + (f" ({how})" if how else "")
            else:
                f["act"] = "No fixed version listed yet; see the vendor advisory" + (f". {k['requiredAction']}" if k else "")
            if it.get("eol") and f.get("fixed") and vtuple(f["fixed"])[:1] > vtuple(raw)[:1]:
                f["act"] = (f"Fixed only in tvOS {f['fixed']}, which Apple doesn't offer for this model. "
                            "Replace the Apple TV, or use Accept risk (the board still watches for an update)")
            f["first"] = self.seen.setdefault(f"{it['key']}|{cid}", now)
        rank = {"CRITICAL": 0, "HIGH": 1, "CHECK": 1, "MEDIUM": 2, "LOW": 3, "NOTE": 3, "UNKNOWN": 4}
        it["cves"] = sorted(found.values(), key=lambda f: (not f["kev"], rank.get(f["sev"], 5), f["id"]))
        if prof.get("best_effort"):
            it["best_effort"] = True
        if prof.get("note"):
            it["note"] = (it.get("note", "") + " " + prof["note"]).strip()

    def _apple_current(self, it: dict, raw: str) -> None:
        """Apple devices: compare with Apple's newest release (SOFA feed). HomePods and
        HomeView follow tvOS numbering. Models Apple dropped (eol) are never 'current'."""
        osn = {"tvos": "tvos", "homepod": "tvos", "ios": "ios", "ipados": "ios", "macos": "macos"}.get(it["profile"])
        rel = self.apple.get(osn) if osn else None
        if not rel or not vtuple(raw) or it.get("eol"):
            return
        newest = max(rel.values(), key=vtuple)
        if vcmp(raw, newest) >= 0:
            it["uptodate"] = True
        else:
            it["latest"] = newest

    def _host_for(self, it: dict) -> str:
        """IP for a device HA only hears from: inventory firmware_check entry (IP or
        device_tracker), else a UniFi tracker named like the device."""
        want = self._fw_hosts.get(it["name"].lower(), "")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", want):
            return want
        brand = it["name"].split()[0].lower()
        for st in self._states:
            eid = st.get("entity_id", "")
            if not eid.startswith("device_tracker."):
                continue
            a = st.get("attributes") or {}
            if (want and eid == want) or (not want and brand in (eid + " " + str(a.get("friendly_name", ""))).lower()):
                ip = str(a.get("ip") or "")
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                    return ip
        return ""

    async def _ecowitt_firmware(self, client, it: dict) -> None:
        """Ecowitt gateways check Ecowitt's servers themselves; their local API says
        whether newer firmware exists (get_device_info: newVersion, curr_msg)."""
        ip = self._host_for(it)
        if not ip:
            return
        try:
            ver = (await client.get(f"http://{ip}/get_version", timeout=10)).json()
            info = (await client.get(f"http://{ip}/get_device_info", timeout=10)).json()
        except (httpx.HTTPError, ValueError) as e:
            log.info("Ecowitt firmware check at %s failed: %s", ip, e)
            return
        m = re.search(r"V(\d+(?:\.\d+)+)", str(ver.get("version", "")))
        if m:
            it["version"] = "V" + m.group(1)
        if str(info.get("newVersion", "0")) == "1":
            nv = re.search(r"New Version:\s*V?([0-9.]+)", str(info.get("curr_msg", "")), re.I)
            it["latest"] = "V" + nv.group(1) if nv else "newer firmware"
            it["how"] = "WS View Plus / Ecowitt app > the gateway > Firmware upgrade"
        elif m:
            it["uptodate"] = True

    async def _check_debian(self, client, it: dict) -> None:
        """Pi OS: list the CVEs fixed by Debian security updates that are waiting on the Pi.
        No waiting security updates = up to date."""
        it["version"] = re.sub(r"^(\d[\d.]*)\s+\(?(\w+)\)?$", r"Debian \1 (\2)", it["version"])
        if self.apt is None:  # older Pi script: version only
            it["status"] = "nofeed"
            return
        rel = (re.search(r"\d+", it["version"]) or [""])[0] or "13"
        found: dict[str, dict] = {}
        for src, inst, cand in self.apt.get("pkgs", [])[:60]:
            for f in await self.feeds.debian(client, rel, src, inst, cand):
                f.update(kev=bool(self.feeds.kev.get(f["id"])), act=f"Update the Pi ({PROFILES['debian']['how']}); "
                         f"{src} {cand} fixes it", first=self.seen.setdefault(f"{it['key']}|{f['id']}",
                         datetime.now(timezone.utc).isoformat(timespec="minutes")))
                found.setdefault(f["id"], f)
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        it["cves"] = sorted(found.values(), key=lambda f: (not f["kev"], rank.get(f["sev"], 5), f["id"]))
        n = len(self.apt.get("pkgs", []))
        if n:
            it["latest"] = f"{n} security update{'s' if n != 1 else ''}"
        else:
            it["uptodate"] = True
        it["note"] = (it.get("note", "") + f" Security updates checked {self.apt.get('at', '')[:16].replace('T', ' ')}.").strip()

    async def _check_windows(self, client, it: dict, max_age: float) -> None:
        """Windows: compare the OS build with Microsoft's newest monthly update for that
        build line, and list the CVEs fixed in later builds (MSRC security update guide)."""
        b = re.search(r"(?<!\d)(\d{5})\.(\d{1,5})(?!\d)", it.get("version") or "")
        if not b:
            it["status"] = "unknown"
            it["settable"] = True
            return
        major, ubr = b.group(1), int(b.group(2))
        it["version"] = _win_ver(major, ubr)
        if WIN_REL.get(major) and "version " not in it.get("note", ""):
            it["note"] = (it.get("note", "") + f" Windows version {WIN_REL[major]}.").strip()
        if not it.get("model") or it["model"] == "Windows":
            it["model"] = "Windows 11" if int(major) >= 22000 else "Windows 10"
        ms = await self.feeds.msrc(client, max_age or self.hours * 0.9)
        newest = ms.get("builds", {}).get(major)
        if not newest:  # e.g. an Insider build or a line Microsoft no longer patches
            it["status"] = "nofeed"
            it["note"] = (it.get("note", "") + f" No Microsoft security updates list build {major}.").strip()
            return
        if ubr >= newest:
            it["uptodate"] = True
        else:
            it["latest"] = f"{major}.{newest}"
        how = PROFILES["windows"]["how"]
        now = datetime.now(timezone.utc).isoformat(timespec="minutes")
        found = {}
        for v in ms.get("vulns", []):
            fx = v["fixes"].get(major)
            if not fx or ubr >= fx[0]:
                continue
            k = self.feeds.kev.get(v["id"])
            links = [["Microsoft security update guide", f"https://msrc.microsoft.com/update-guide/vulnerability/{v['id']}"],
                     ["Full CVE record (NVD)", f"https://nvd.nist.gov/vuln/detail/{v['id']}"]]
            if k:
                links.append(["CISA KEV entry", f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={v['id']}"])
            found[v["id"]] = {"id": v["id"], "sev": v["sev"], "score": v["score"], "fixed": f"{major}.{fx[0]}",
                              "src": "MSRC", "sum": v["title"] or "Windows security fix.", "links": links,
                              "kev": bool(k), "due": (k or {}).get("dueDate", ""),
                              "act": f"Install Windows updates ({how})" + (f"; KB{fx[1]} fixes it" if fx[1] else ""),
                              "first": self.seen.setdefault(f"{it['key']}|{v['id']}", now)}
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        it["cves"] = sorted(found.values(), key=lambda f: (not f["kev"], rank.get(f["sev"], 5), f["id"]))

    def _newest_for(self, it: dict) -> str:
        """Newest release this device can install. Apple models Apple dropped: the newest
        release of their own major line (e.g. tvOS 26.x); everything else: the waiting update."""
        if it.get("eol"):
            osn = {"tvos": "tvos", "homepod": "tvos", "ios": "ios", "ipados": "ios", "macos": "macos"}.get(it.get("profile"))
            raw = re.sub(r"^\D+", "", it.get("version") or "")
            line = (self.apple.get(osn) or {}).get(str(vtuple(raw)[0])) if osn and vtuple(raw) else None
            if line:
                return line
        return it.get("latest") or ""

    async def _check_accepts(self, items: list[dict]) -> None:
        """Accepted risk ends when the device's version changes, a newer release it can
        install appears (alert), or a CVE on it becomes actively exploited (alert via KEV)."""
        changed = False
        for it in items:
            a = self.accepts.get(it["key"])
            if not a:
                continue
            new = self._newest_for(it)
            raw = lambda v: re.sub(r"^\D+", "", v or "")
            ids = {c["id"] for c in it.get("cves", [])}
            if it.get("version") != a.get("version"):
                why = None  # updated: just check it again
            elif new and vtuple(raw(new)) and vcmp(raw(new), raw(a.get("watch") or a["version"])) > 0:
                why = "update"
                await self._fire("threat_board_update_available",
                                 {"name": it["name"], "version": it.get("version", ""), "new": new})
            elif any(c["kev"] and c["id"] not in a.get("ids", []) for c in it.get("cves", [])):
                why = "kev"
            else:
                it["accepted"] = a["at"][:10]
                it["watch"] = a.get("watch") or a["version"]
                it["acc_n"] = len(ids)
                continue
            log.info("Threat Board: accepted risk for %s ended (%s)", it["name"], why or "version changed")
            self.accepts.pop(it["key"], None)
            if why == "update":
                it["note"] = (f"{new} is now available; your accepted risk was cleared so you can update. "
                              + it.get("note", "")).strip()
            changed = True
        if changed:
            self._save("accepts.json", self.accepts)

    # ------------------------------------------------------------ results
    async def _publish(self, items: list[dict]) -> dict:
        await self._check_accepts(items)
        ignored, counts = [], {"kev": 0, "high": 0, "medlow": 0, "notes": 0, "clear": 0, "unknown": 0, "nofeed": 0,
                               "accepted": 0}
        uniq: dict[str, set] = {"kev": set(), "high": set(), "medlow": set(), "notes": set()}
        new_kev = []
        prev = {f"{i['key']}|{c['id']}" for i in self.last.get("items", []) for c in i.get("cves", [])}
        for it in items:
            keep = []
            for c in it.get("cves", []):
                k = f"{it['key']}|{c['id']}"
                ig = self.ignores.get(k)
                if ig and not (c["kev"] and not ig.get("was_kev")):
                    ignored.append({"item": it["key"], "name": it["name"], "id": c["id"],
                                    "reason": ig.get("reason", ""), "at": ig.get("at", "")})
                    continue
                if ig:  # came back because it is now actively exploited
                    c["returned"] = True
                keep.append(c)
                if c["kev"] and k not in prev and self.last:
                    new_kev.append({"name": it["name"], "id": c["id"]})
            it["cves"] = keep[:25]
            it["more"] = max(0, len(keep) - 25)
            # The rest as compact "bucket:id" so the dashboard can still list them (k/n/h/m)
            it["xids"] = [("k" if c["kev"] else "n" if c.get("note") else "h" if c["sev"] in ("CRITICAL", "HIGH", "CHECK")
                           else "m") + ":" + c["id"] for c in keep[25:300]]
            if it.get("status") not in ("unknown", "nofeed"):
                it["status"] = "kev" if any(c["kev"] for c in keep) else "open" if keep else "clear"
            # On the newest release: green. What's left has no fix yet, so there's nothing to do.
            raw = re.sub(r"^\D+", "", it.get("version") or "")
            fixable = any(c.get("fixed") and (c.get("src") == "Debian" or vcmp(c["fixed"], raw) > 0) for c in keep)
            if it.get("status") == "nofeed" and it.get("version") and (it.get("conf_at") or not it.get("uptodate")) \
                    and not it.get("latest"):
                it["confirmable"] = True  # nothing online says what's newest: you can confirm it
            if it.get("uptodate") and it.get("version") and it.get("status") != "unknown" and not fixable:
                it["status"] = "current"
                for c in keep:
                    c["nofix"] = True
            if it.get("accepted") and keep and it["status"] in ("kev", "open", "current"):
                it["status"] = "accepted"  # still listed on the row, not counted in the tiles
            if self.notes.get(it["key"]):
                it["note"] = (self.notes[it["key"]] + " " + it.get("note", "")).strip()
            for c in ([] if it["status"] in ("current", "accepted") else keep):  # each CVE counts once
                b = "kev" if c["kev"] else "notes" if c.get("note") else \
                    "high" if c["sev"] in ("CRITICAL", "HIGH", "CHECK") else "medlow"
                uniq[b].add(c["id"])
            if it["status"] in ("clear", "unknown", "nofeed", "current", "accepted"):
                counts["clear" if it["status"] == "current" else it["status"]] += 1
        for b, ids in uniq.items():
            counts[b] = len(ids - (uniq["kev"] if b != "kev" else set()))
        self._save("seen.json", self.seen)
        self._track_since(items)
        now = datetime.now(timezone.utc)
        summary = {
            "updated": now.isoformat(timespec="seconds"),
            "next": (now + timedelta(hours=self.hours)).isoformat(timespec="seconds"),
            "kev_catalog": self.feeds.kev_version, "feeds": dict(self.feeds.status),
            "counts": counts, "total": len(items),
            "categories": [[k, n] for k, n in CATEGORIES if any(i["cat"] == k for i in items)],
            "ignored": ignored,
        }
        self.last = {"summary": summary, "items": items}
        open_count = counts["kev"] + counts["high"] + counts["medlow"] + counts["notes"]
        await self._set_state("sensor.threat_board", open_count,
                              {**summary, "friendly_name": "Threat Board", "icon": "mdi:shield-alert",
                               "unit_of_measurement": "open"})
        for key, label in CATEGORIES:
            rows = [self._slim(i) for i in items if i["cat"] == key]
            await self._set_state(f"sensor.threat_board_{key}", len(rows),
                                  {"items": rows, "friendly_name": f"Threat Board {label}", "icon": "mdi:shield-search"})
        for nk in new_kev:
            await self._fire("threat_board_new_kev", nk)
        await self._announce_high(items)
        log.info("Threat Board sweep: %s items, %s open (%s actively exploited)", len(items), open_count, counts["kev"])
        return {"items": len(items), "open": open_count, "counts": counts, "feeds": summary["feeds"]}

    def _track_since(self, items: list[dict]) -> None:
        """Date each item's current version was first seen (the dashboard's UPDATED column).
        Versions already there on the first run get today's date marked "base" (on or before)."""
        today = datetime.now(timezone.utc).date().isoformat()
        first, changed = not self.since, False
        for it in items:
            v = it.get("version")
            if not v:
                continue
            old = rec = self.since.get(it["key"])
            if not old or old.get("v") != v:
                rec = {"v": v, "at": today}
                if first or not old:  # not an update we watched happen: "on or before"
                    rec["base"] = True
                self.since[it["key"]] = rec
                changed = True
            it["since"] = rec["at"]
            if rec.get("base"):
                it["since_base"] = True
        if changed:
            self._save("since.json", self.since)

    async def _announce_high(self, items: list[dict]) -> None:
        """One alert per sweep for high/critical CVEs never announced before (actively
        exploited ones have their own alert; accepted-risk devices are skipped).
        The first run only records what's already there, so it doesn't flood the phone."""
        live = {f"{i['key']}|{c['id']}": (i, c) for i in items for c in i.get("cves", [])
                if c["sev"] in ("CRITICAL", "HIGH") and not c.get("note")}
        for i in items:  # past the first 25 per device: compact ids ("h:" = high/critical)
            for x in i.get("xids", []):
                if x.startswith("h:"):
                    live.setdefault(f"{i['key']}|{x[2:]}", (i, {"id": x[2:], "sev": "HIGH", "kev": False}))
        if self.alerted is None:
            self.alerted = sorted(live)
            self._save("alerted.json", self.alerted)
            return
        known = set(self.alerted)
        new = [(i, c) for k, (i, c) in live.items() if k not in known
               and not c["kev"] and i.get("status") != "accepted"]
        if new:
            per: dict[str, int] = {}
            for i, _ in new:
                per[i["name"]] = per.get(i["name"], 0) + 1
            crit = sum(1 for _, c in new if c["sev"] == "CRITICAL")
            await self._fire("threat_board_new_high", {
                "count": len(new), "critical": crit,
                "systems": ", ".join(f"{n} ({k})" for n, k in sorted(per.items(), key=lambda x: -x[1])[:5])
                + (f" and {len(per) - 5} more" if len(per) > 5 else ""),
                "first": new[0][1]["id"]})
        # Keep only what's still open, so a CVE that comes back later alerts again
        self.alerted = sorted(set(live))
        self._save("alerted.json", self.alerted)

    @staticmethod
    def _slim(i: dict) -> dict:
        keep = ("key", "name", "cat", "group", "room", "version", "src", "status", "cves", "more",
                "note", "best_effort", "model", "confirmed", "latest", "lead", "eol", "manual", "find", "settable",
                "confirmable", "conf_at", "xids", "accepted", "watch", "since", "since_base")
        out = {k: i[k] for k in keep if i.get(k) not in (None, "", [], False)}
        out["short"] = _short(i["name"])
        return out

    async def _set_state(self, entity_id: str, state, attrs: dict) -> None:
        if not self.token:
            return
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(f"http://supervisor/core/api/states/{entity_id}",
                             headers={"Authorization": f"Bearer {self.token}"},
                             json={"state": state, "attributes": attrs})
            if r.status_code >= 400:
                log.warning("Could not set %s: %s %s", entity_id, r.status_code, r.text[:200])

    async def _fire(self, event: str, data: dict) -> None:
        if not self.token:
            return
        async with httpx.AsyncClient(timeout=30) as c:
            await c.post(f"http://supervisor/core/api/events/{event}",
                         headers={"Authorization": f"Bearer {self.token}"}, json=data)

    # ------------------------------------------------------------ actions from the dashboard
    async def handle(self, data: dict) -> None:
        action = str(data.get("action", ""))
        item = str(data.get("item", ""))[:80]
        cve = str(data.get("cve", ""))[:40]
        if action == "set_version" and item:
            ver = " ".join(str(data.get("version", "")).split())
            if ver and not re.fullmatch(r"[\w .:+~()/-]{1,40}", ver):
                log.warning("Threat Board: rejected version text for %s", item)
                return
            known = {i["key"] for i in self.last.get("items", []) if i.get("manual") or i.get("src") == "manual"
                     or i.get("status") == "unknown" or i.get("settable")}
            if item not in known:
                return
            if ver:
                self.versions[item] = {"version": ver, "by": "manual",
                                       "at": datetime.now().isoformat(timespec="minutes")}
            else:
                self.versions.pop(item, None)
            self._save("versions.json", self.versions)
            self.notes.pop(item, None)
            await self.sweep(refresh_feeds=False)
        elif action in ("confirm_latest", "unconfirm") and item:
            it = next((i for i in self.last.get("items", []) if i["key"] == item and i.get("confirmable")), None)
            if not it:
                return
            if action == "confirm_latest":
                self.confirms[item] = {"version": it["version"], "at": datetime.now().isoformat(timespec="minutes")}
            else:
                self.confirms.pop(item, None)
            self._save("confirms.json", self.confirms)
            await self.sweep(refresh_feeds=False)
        elif action in ("accept", "unaccept") and item:
            it = next((i for i in self.last.get("items", []) if i["key"] == item), None)
            if not it:
                return
            if action == "accept":
                if not it.get("cves") or it.get("status") not in ("kev", "open", "current"):
                    return
                self.accepts[item] = {"version": it.get("version", ""), "watch": self._newest_for(it) or it.get("version", ""),
                                      "ids": [c["id"] for c in it.get("cves", [])],
                                      "reason": str(data.get("reason", ""))[:120],
                                      "at": datetime.now().isoformat(timespec="minutes")}
            else:
                self.accepts.pop(item, None)
            self._save("accepts.json", self.accepts)
            await self.sweep(refresh_feeds=False)
        elif action == "ignore" and item and re.fullmatch(r"[A-Z]+-[\w.-]+", cve):
            was_kev = any(c["id"] == cve and c["kev"] for i in self.last.get("items", [])
                          if i["key"] == item for c in i.get("cves", []))
            self.ignores[f"{item}|{cve}"] = {"reason": str(data.get("reason", ""))[:120],
                                             "at": datetime.now(timezone.utc).isoformat(timespec="minutes"),
                                             "was_kev": was_kev}
            self._save("ignores.json", self.ignores)
            await self.sweep(refresh_feeds=False)
        elif action == "restore" and item and cve:
            self.ignores.pop(f"{item}|{cve}", None)
            self._save("ignores.json", self.ignores)
            await self.sweep(refresh_feeds=False)
        elif action == "updated" and item:
            before = next((i["version"] for i in self.last.get("items", []) if i["key"] == item), "")
            self.notes.pop(item, None)
            res = await self.sweep(refresh_feeds=False)
            after = next((i for i in self.last.get("items", []) if i["key"] == item), None)
            if after and after.get("cves") and after["version"] == before:
                t = datetime.now().strftime("%H%M")
                self.notes[item] = f"Still on {before} as of {t}; rechecking in 15 and 60 min."
                await self._publish(self.last["items"])
                for delay in (900, 3600):
                    asyncio.get_running_loop().call_later(delay, self._kick.set)
            return res
        elif action == "rescan":
            self._kick.set()

    async def report(self, data: dict) -> None:
        """Versions sent by a machine HA can't see (the Pi's version script, through a
        local-only webhook automation). Only fills hand-kept items, at most every 5 min."""
        loop = asyncio.get_running_loop()
        if loop.time() - self._last_report < 300:
            return
        vers = data.get("versions")
        if not isinstance(vers, dict):
            return
        by_name = {i["name"].lower(): i["key"] for i in self.last.get("items", []) if i.get("manual")}
        changed = False
        apt = vers.pop("_debian_security", None)
        if isinstance(apt, list):  # [[source package, installed, candidate], ...]
            pk = r"[a-z0-9][a-z0-9+.-]{0,60}"
            vr = r"[\w.:+~-]{1,60}"
            pkgs = sorted({(str(a[0]), str(a[1]), str(a[2])) for a in apt[:200]
                           if isinstance(a, list) and len(a) == 3 and re.fullmatch(pk, str(a[0]))
                           and re.fullmatch(vr, str(a[1])) and re.fullmatch(vr, str(a[2]))})
            new = {"pkgs": [list(p) for p in pkgs], "at": datetime.now().isoformat(timespec="minutes")}
            changed = changed or (self.apt or {}).get("pkgs") != new["pkgs"]
            self.apt = new
            self._save("apt.json", self.apt)
        for name, ver in list(vers.items())[:20]:
            key = by_name.get(str(name).lower())
            ver = " ".join(str(ver or "").split())
            if not key or not re.fullmatch(r"[\w .:+~()/-]{1,40}", ver):
                continue
            old = self.versions.get(key, {})
            if old.get("version") != ver or old.get("by") != "pi":
                changed = True
            self.versions[key] = {"version": ver, "by": "pi", "at": datetime.now().isoformat(timespec="minutes")}
        self._last_report = loop.time()
        self._save("versions.json", self.versions)
        if changed:
            await self.sweep(refresh_feeds=False)

    # ------------------------------------------------------------ loops
    async def run(self) -> None:
        asyncio.create_task(self._listen())
        await asyncio.sleep(20)  # let HA settle after an app restart
        full_due = 0.0
        while True:
            try:
                loop = asyncio.get_running_loop()
                full = loop.time() >= full_due
                await self.sweep(refresh_feeds=full)
                if full:
                    full_due = loop.time() + self.hours * 3600
            except Exception:  # never let the board take down the MCP server
                log.exception("Threat Board sweep failed")
            self._kick.clear()
            try:
                await asyncio.wait_for(self._kick.wait(), timeout=self.hours * 3600)
            except asyncio.TimeoutError:
                pass

    async def _listen(self) -> None:
        """Receive threat_board_action events (fired from the dashboard by an admin)."""
        while self.token:
            try:
                async with websockets.connect("ws://supervisor/core/websocket", max_size=4 * 2**20) as ws:
                    await ws.recv()
                    await ws.send(json.dumps({"type": "auth", "access_token": self.token}))
                    if json.loads(await ws.recv()).get("type") != "auth_ok":
                        raise RuntimeError("auth failed")
                    await ws.send(json.dumps({"id": 1, "type": "subscribe_events",
                                              "event_type": "threat_board_action"}))
                    await ws.send(json.dumps({"id": 2, "type": "subscribe_events",
                                              "event_type": "threat_board_report"}))
                    if self.last:  # HA may have restarted: put the board back right away
                        asyncio.create_task(self._publish(self.last["items"]))
                    async for msg in ws:
                        m = json.loads(msg)
                        if m.get("type") == "event":
                            ev = m["event"]
                            if ev.get("event_type") == "threat_board_report":
                                asyncio.create_task(self.report(ev.get("data") or {}))
                                continue
                            user = (ev.get("context") or {}).get("user_id")
                            if not user:
                                continue  # only actions a signed-in person took on the dashboard
                            log.info("Threat Board action from dashboard: %s", ev.get("data"))
                            asyncio.create_task(self.handle(ev.get("data") or {}))
            except Exception as e:
                log.warning("Threat Board event listener reconnecting: %s", e)
                await asyncio.sleep(30)
