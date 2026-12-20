import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))

from tb_engine import classify  # noqa: E402
from tb_feeds import in_range, vcmp  # noqa: E402


def test_vcmp():
    assert vcmp("27.2.1", "27.2") > 0
    assert vcmp("6.1.7.37215", "5.1.12") > 0
    assert vcmp("2.14.4", "2.14.4") == 0
    assert vcmp("26.6", "26.6.1") < 0


def test_in_range_end_excluding():
    m = {"criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", "versionStartIncluding": "26.0",
         "versionEndExcluding": "26.7.1"}
    assert in_range("26.6", m) == (True, "26.7.1")
    assert in_range("27.3.0", m)[0] is False
    assert in_range("15.0", m)[0] is False


def test_in_range_exact_and_unbounded():
    assert in_range("4.3", {"criteria": "cpe:2.3:a:pi-hole:pi-hole:4.3:*:*:*:*:*:*:*"})[0]
    assert not in_range("6.1", {"criteria": "cpe:2.3:a:pi-hole:pi-hole:4.3:*:*:*:*:*:*:*"})[0]
    # "every version" with no bounds is too vague to report
    assert not in_range("6.1", {"criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"})[0]


def test_classify():
    udm = {"manufacturer": "Ubiquiti Networks", "model": "UDMPRO", "name": "UniFi Router Pro",
           "sw_version": "6.1.7", "identifiers": []}
    assert classify(udm)["profile"] == "udm"
    ap = {**udm, "model": "UAL6"}
    assert classify(ap)["group"] == "Access points"
    hp = {"manufacturer": "Apple", "model": "HomePod Mini", "name": "x", "sw_version": "27.2.1",
          "identifiers": [["apple_tv", "AA"]]}
    assert classify(hp)["group"] == "HomePods"
    mac = {"manufacturer": "Apple", "model": "Mac17,2", "name": "m", "sw_version": "27.3.0",
           "identifiers": [["mobile_app", "x"]]}
    assert classify(mac)["version"] == "macOS 27.3.0"
    z2m = {"manufacturer": "Home Assistant App: Zigbee2MQTT", "model": "Home Assistant App", "name": "Zigbee2MQTT",
           "sw_version": "2.14.4-1", "identifiers": [["hassio", "45df7312_zigbee2mqtt"]]}
    assert classify(z2m)["version"] == "2.14.4"
    assert classify({"manufacturer": "Leviton", "model": "Decora", "identifiers": [["mqtt", "x"]]}) is None


# ---- v0.4.0 ----
from tb_github import changelog_sections, security_lines  # noqa: E402


def test_router_dupes_and_protect():
    assert classify({"identifiers": [["upnp", "x"]], "manufacturer": "Ubiquiti Networks", "model": "UDM-Pro"}) is None
    p = classify({"identifiers": [["unifiprotect", "70A7"]], "manufacturer": "Ubiquiti", "model": "UDM Pro",
                  "name_by_user": "UniFi Dreammaker Pro (ISP IP)", "sw_version": "7.4.114"})
    assert p["name"] == "UniFi Protect" and p["profile"] == "unifi_protect" and p["cat"] == "software"


def test_apps_grouped_under_core():
    core = classify({"identifiers": [["hassio", "core"]], "sw_version": "2026.12.2"})
    app = classify({"identifiers": [["hassio", "core_ssh"]], "name": "Terminal & SSH", "sw_version": "10.6.0"})
    os_ = classify({"identifiers": [["hassio", "OS"]], "sw_version": "18.4"})
    assert core["group"] == app["group"] == "Home Assistant Core" and core["lead"]
    assert app["slug"] == "core_ssh" and "group" not in os_


def test_slzb_version_and_old_apple_tv():
    s = classify({"identifiers": [["smlight_slzb", "x"]], "manufacturer": "SMLIGHT", "name": "SLZB-06",
                  "sw_version": "core: v3.4.8 / zigbee: 20261212"})
    assert s["version"] == "v3.4.8 · zb 20261212"
    a = classify({"identifiers": [["apple_tv", "x"]], "manufacturer": "Apple", "model": "Apple TV 4", "sw_version": "26.6.1"})
    b = classify({"identifiers": [["apple_tv", "y"]], "manufacturer": "Apple", "model": "Apple TV 4K (gen 3)", "sw_version": "27.2"})
    assert a["eol"] and not b["eol"]


def test_changelog_security_lines():
    text = "# Changelog\n\n## 10.6.0\n\n- Fixes a password authentication bypass\n- Bump base\n\n## 10.5.0\n\n- Tidy\n"
    secs = changelog_sections(text)
    assert [v for v, _ in secs] == ["10.6.0", "10.5.0"]
    assert security_lines(secs[0][1]) == ["Fixes a password authentication bypass"]
    assert security_lines(secs[1][1]) == []


def test_udm_friendly_name():
    for model in ("UDMPRO", "UDM-Pro", "UDM Pro"):
        d = classify({"identifiers": [["unifi", "x"]], "manufacturer": "Ubiquiti", "model": model,
                      "name_by_user": "UniFi Dreammaker Pro (ISP IP)", "sw_version": "6.1.7.37215"})
        assert d["name"] == "UniFi Dream Machine Pro" and d["profile"] == "udm"


def test_manual_item_dropped_when_ha_reports_it(tmp_path):
    import json
    from tb_engine import ThreatBoard
    (tmp_path / ".storage").mkdir()
    (tmp_path / "dashboards").mkdir()
    (tmp_path / ".storage/core.device_registry").write_text(json.dumps({"data": {"devices": [
        {"id": "m", "identifiers": [["mobile_app", "x"]], "manufacturer": "Apple", "model": "Mac14,3",
         "name": "Shop Mac mini", "sw_version": "27.0.0"}]}}))
    (tmp_path / "dashboards/threat_board_inventory.yaml").write_text(
        "items:\n  - name: Shop Mac mini\n    category: computers\n    profile: macos\n    version: ''\n")
    tb = ThreatBoard({"root": str(tmp_path), "supervisor_token": "", "state_dir": str(tmp_path / "d")})
    inv = tb.inventory()
    assert [(i["name"], i["version"]) for i in inv] == [("Shop Mac mini", "macOS 27.0.0")]


def test_homeview():
    it = classify({"identifiers": [["apple_homeview", "D2:CD"]], "manufacturer": "Apple", "model": "HomeView",
                   "name": "Homeview", "name_by_user": "Kitchen HomeView", "sw_version": "27.3"})
    assert it["profile"] == "homepod" and it["cat"] == "hubs" and it["name"] == "Kitchen HomeView"
    assert it["version"] == "27.3"


def test_debcmp_and_cvss():
    from tb_feeds import cvss31, debcmp
    assert debcmp("3.5.4-1~deb13u2", "3.5.4-1") < 0 < debcmp("3.5.4-1~deb13u2", "3.5.1-1")
    assert debcmp("1:2.0-1", "3.0-1") > 0 and debcmp("1.0~rc1-1", "1.0-1") < 0 and debcmp("2.4-1", "2.4-1") == 0
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0


def _tb(tmp_path, devices, yaml_text="items: []\n"):
    import json
    from tb_engine import ThreatBoard
    (tmp_path / ".storage").mkdir(exist_ok=True)
    (tmp_path / "dashboards").mkdir(exist_ok=True)
    (tmp_path / ".storage/core.device_registry").write_text(json.dumps({"data": {"devices": devices}}))
    (tmp_path / "dashboards/threat_board_inventory.yaml").write_text(yaml_text)
    return ThreatBoard({"root": str(tmp_path), "supervisor_token": "", "state_dir": str(tmp_path / "d")})


def test_current_status_green(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [
        {"id": "a", "identifiers": [["apple_tv", "1"]], "manufacturer": "Apple", "model": "HomePod Mini",
         "name": "Gym", "sw_version": "27.3"},
        {"id": "b", "identifiers": [["apple_tv", "2"]], "manufacturer": "Apple", "model": "HomePod Mini",
         "name": "Theater", "sw_version": "27.2.1"},
        {"id": "c", "identifiers": [["apple_tv", "3"]], "manufacturer": "Apple", "model": "Apple TV HD",
         "name": "Gym TV", "sw_version": "26.6.1"},
        {"id": "p", "identifiers": [["tesla", "x"]], "manufacturer": "Tesla", "model": "Powerwall",
         "name": "Powerwall 192.0.2.10", "sw_version": None},
    ])
    tb.apple = {"tvos": {"27": "27.3", "26": "26.6.1"}}
    items = tb.inventory()
    for it in items:
        tb._apple_current(it, it["version"])
        it["status"] = "nofeed" if it["profile"] == "none" else "clear"
        it["cves"] = []
    gym = next(i for i in items if i["name"] == "Gym")
    gym["cves"] = [{"id": "CVE-1", "kev": False, "sev": "HIGH", "fixed": ""}]  # no fix exists yet
    asyncio.run(tb._publish(items))
    st = {i["name"]: i["status"] for i in items}
    assert st["Gym"] == "current" and gym["cves"][0]["nofix"]
    assert st["Theater"] == "clear" and next(i for i in items if i["name"] == "Theater")["latest"] == "27.3"
    assert st["Gym TV"] == "clear"  # Apple dropped it: never "current"
    assert tb.last["summary"]["counts"]["high"] == 0
    pw = next(i for i in items if "Powerwall" in i["name"])
    assert pw["settable"] and "My Home Info" in pw["find"]


def test_pi_report_security_updates(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [], "items:\n  - name: Raspberry Pi (Pi OS)\n    category: computers\n    profile: none\n")
    tb.last = {"items": tb.inventory()}
    assert tb.last["items"][0]["profile"] == "debian"
    sent = {"versions": {"Raspberry Pi (Pi OS)": "Debian 13.5 (trixie)", "_debian_security": [
        ["openssl", "3.5.1-1", "3.5.4-1~deb13u2"], ["bad name!", "1", "2"], ["x", "1"]]}}

    async def go():
        async def nosweep(**k):
            return {}
        tb.sweep = nosweep
        await tb.report(sent)
    asyncio.run(go())
    assert tb.apt["pkgs"] == [["openssl", "3.5.1-1", "3.5.4-1~deb13u2"]]
    assert tb.versions["manual:raspberry_pi_pi_os"]["version"] == "Debian 13.5 (trixie)"


def test_ecowitt_and_confirm_latest(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [
        {"id": "e", "identifiers": [["ecowitt", "x"]], "manufacturer": "Ecowitt", "model": "GW3000B",
         "name": "GW3000B", "sw_version": "160"},
        {"id": "s", "identifiers": [["sofabaton_x1s", "y"]], "manufacturer": "Sofabaton", "model": "X2",
         "name": "Theater X2 hub", "sw_version": "9"},
    ])
    tb._states = [{"entity_id": "device_tracker.ecowitt_weather_gateway", "attributes": {"ip": "192.0.2.20"}}]

    class Resp:
        def __init__(self, d):
            self.d = d

        def json(self):
            return self.d

    class Client:
        def __init__(self, new):
            self.new = new

        async def get(self, url, timeout=0):
            assert url.startswith("http://192.0.2.20/")
            if url.endswith("get_version"):
                return Resp({"version": "Version: GW3000B_V1.6.0"})
            return Resp({"newVersion": self.new, "curr_msg": "New Version:V1.6.2\r\n- fixes"})

    async def run(new):
        items = tb.inventory()
        for it in items:
            await tb._check(Client(new), it, {}, 1e9)
        await tb._publish(items)
        return {i["name"]: i for i in items}

    got = asyncio.run(run("0"))
    eco, sb = got["Ecowitt GW3000B"], got["Sofabaton Theater X2 hub"]
    assert eco["version"] == "V1.6.0" and eco["status"] == "current" and not eco.get("confirmable")
    assert sb["status"] == "nofeed" and sb["confirmable"]
    assert asyncio.run(run("1"))["Ecowitt GW3000B"]["latest"] == "V1.6.2"

    async def confirm():
        async def nosweep(**k):
            return {}
        tb.sweep = nosweep
        await tb.handle({"action": "confirm_latest", "item": "s"})
    asyncio.run(confirm())
    del tb.sweep
    got = asyncio.run(run("0"))
    assert got["Sofabaton Theater X2 hub"]["status"] == "current" and got["Sofabaton Theater X2 hub"]["conf_at"]
    tb.confirms["s"]["version"] = "8"  # hub updated since: confirmation no longer counts
    assert asyncio.run(run("0"))["Sofabaton Theater X2 hub"]["status"] == "nofeed"


def test_extra_ids_listed(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [])
    it = {"key": "x", "name": "X", "cat": "software", "status": "open", "version": "1",
          "cves": [{"id": f"CVE-2026-{n}", "kev": n == 30, "sev": "HIGH" if n % 2 else "LOW", "fixed": "2"}
                   for n in range(40)]}
    asyncio.run(tb._publish([it]))
    assert len(it["cves"]) == 25 and it["more"] == 15 and len(it["xids"]) == 15
    assert "k:CVE-2026-30" in it["xids"] and "h:CVE-2026-31" in it["xids"] and "m:CVE-2026-32" in it["xids"]


def test_accept_risk_until_update(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [])
    tb.apple = {"tvos": {"27": "27.3", "26": "26.6.1"}}
    fired = []

    async def fire(ev, data):
        fired.append((ev, data))
    tb._fire = fire

    def item(kev=False):
        return {"key": "atv", "name": "Gym AppleTV", "cat": "hubs", "profile": "tvos", "eol": True,
                "version": "26.6.1", "status": "open",
                "cves": [{"id": "CVE-2026-1", "kev": False, "sev": "HIGH", "fixed": "27.2"}]
                + ([{"id": "CVE-2026-9", "kev": True, "sev": "HIGH", "fixed": "27.2"}] if kev else [])}
    it = item()
    asyncio.run(tb._publish([it]))
    assert it["status"] == "open" and tb.last["summary"]["counts"]["high"] == 1

    async def accept():
        async def nosweep(**k):
            return {}
        tb.sweep = nosweep
        await tb.handle({"action": "accept", "item": "atv"})
    asyncio.run(accept())
    assert tb.accepts["atv"]["watch"] == "26.6.1"
    it = item()
    asyncio.run(tb._publish([it]))
    c = tb.last["summary"]["counts"]
    assert it["status"] == "accepted" and c["high"] == 0 and c["accepted"] == 1 and it["cves"]
    # Apple ships 26.6.2 for old models: alert, accepted risk cleared
    tb.apple["tvos"]["26"] = "26.6.2"
    it = item()
    asyncio.run(tb._publish([it]))
    assert it["status"] == "open" and "atv" not in tb.accepts
    assert fired == [("threat_board_update_available", {"name": "Gym AppleTV", "version": "26.6.1", "new": "26.6.2"})]
    # A CVE turning actively exploited also brings it back
    tb.apple["tvos"]["26"] = "26.6.1"
    asyncio.run(accept())
    it = item(kev=True)
    asyncio.run(tb._publish([it]))
    assert it["status"] == "kev" and "atv" not in tb.accepts


def test_new_high_alert(tmp_path):
    import asyncio
    tb = _tb(tmp_path, [])
    fired = []

    async def fire(ev, data):
        fired.append((ev, data))
    tb._fire = fire

    def items(*ids):
        return [{"key": "pi", "name": "Raspberry Pi", "cat": "computers", "version": "1", "status": "open",
                 "cves": [{"id": c, "kev": False, "sev": s, "fixed": "2"} for c, s in ids]}]
    asyncio.run(tb._publish(items(("CVE-1", "HIGH"), ("CVE-2", "LOW"))))
    assert fired == [] and tb.alerted == ["pi|CVE-1"]  # first run only records
    asyncio.run(tb._publish(items(("CVE-1", "HIGH"), ("CVE-3", "CRITICAL"), ("CVE-4", "MEDIUM"))))
    assert fired == [("threat_board_new_high", {"count": 1, "critical": 1, "systems": "Raspberry Pi (1)",
                                                "first": "CVE-3"})]
    asyncio.run(tb._publish(items(("CVE-1", "HIGH"), ("CVE-3", "CRITICAL"))))
    assert len(fired) == 1  # nothing new, no second alert


def test_windows_pc(tmp_path):
    import asyncio
    from config_files_mcp.app.tb_feeds import parse_cvrf
    from config_files_mcp.app.tb_engine import classify
    doc = {"Vulnerability": [
        {"CVE": "CVE-2026-5001", "Title": {"Value": "Windows Kernel Elevation of Privilege Vulnerability"},
         "Threats": [{"Type": 3, "Description": {"Value": "Important"}}],
         "CVSSScoreSets": [{"BaseScore": 7.8}],
         "Remediations": [{"FixedBuild": "10.0.26100.7500", "Description": {"Value": "5072033"}, "SubType": "Security Update"},
                          {"FixedBuild": "10.0.26100.9999", "SubType": "Security Hotpatch Update"},
                          {"FixedBuild": "10.0.19045.6800", "Description": {"Value": "5072034"}}]},
        {"CVE": "CVE-2026-5002", "Title": {"Value": "Office thing"}, "Remediations": [{"Description": {"Value": "x"}}]}]}
    vs = parse_cvrf(doc)
    assert vs == [{"id": "CVE-2026-5001", "title": "Windows Kernel Elevation of Privilege Vulnerability",
                   "sev": "HIGH", "score": 7.8, "fixes": {"26100": [7500, "5072033"], "19045": [6800, "5072034"]}}]
    dev = {"id": "w", "identifiers": [["mobile_app", "x"]], "manufacturer": "Microsoft Corporation",
           "model": "Surface", "name": "Shop PC", "sw_version": "10.0.26100.7462"}
    it = classify(dev)
    assert it["profile"] == "windows" and it["version"] == "Windows 11 · 26100.7462" and it["model"] == "Windows 11"
    assert classify({**dev, "sw_version": "Windows 11 Pro"})["version"] == ""  # asks for the build
    assert classify({**dev, "manufacturer": "Apple", "model": "iPhone19,2", "sw_version": "27.3"})["profile"] == "ios"

    tb = _tb(tmp_path, [])

    async def msrc(client, max_age, months=4):
        return {"builds": {"26100": 7500}, "vulns": vs}
    tb.feeds.msrc = msrc
    it = {**it, "key": "w", "room": ""}
    asyncio.run(tb._check(None, it, {}, 0))
    assert it["latest"] == "26100.7500" and [c["id"] for c in it["cves"]] == ["CVE-2026-5001"]
    assert it["cves"][0]["fixed"] == "26100.7500" and "KB5072033" in it["cves"][0]["act"]
    it2 = {**it, "version": "OS build 26100.7500", "cves": []}
    it2.pop("latest")
    asyncio.run(tb._check(None, it2, {}, 0))
    assert it2.get("uptodate") and not it2["cves"]


def test_hass_agent_build_sensor(tmp_path):
    dev = {"id": "h", "identifiers": [["mqtt", "hass.agent-shop-pc"]], "manufacturer": "",
           "model": "Microsoft Windows NT 10.0.26300.0", "name": "Shop PC", "sw_version": "2.1.1"}
    tb = _tb(tmp_path, [dev])
    it = [i for i in tb.inventory() if i["key"] == "h"][0]
    assert it["profile"] == "windows" and it["version"] == "" and it.get("settable")  # no sensor yet
    assert it["model"] == "Windows 11"
    tb._dev_states = {"h": ["42", "26300.7462"]}
    it = [i for i in tb.inventory() if i["key"] == "h"][0]
    assert it["version"] == "Windows 11 · 26300.7462" and it["model"] == "Windows 11" and not it.get("settable")


def test_version_since_dates(tmp_path):
    tb = _tb(tmp_path, [])
    a = {"key": "a", "name": "A", "cat": "software", "version": "1.0"}
    b = {"key": "b", "name": "B", "cat": "software", "version": "2.0"}
    tb._track_since([a, b])
    assert a["since"] and a["since_base"] and b["since_base"]  # first run: "on or before"
    tb.since["a"]["at"] = "2026-01-01"
    a2 = {"key": "a", "name": "A", "cat": "software", "version": "1.0"}
    a3 = {"key": "b", "name": "B", "cat": "software", "version": "2.1"}
    c = {"key": "c", "name": "C", "cat": "software", "version": "9"}
    tb._track_since([a2, a3, c])
    assert a2["since"] == "2026-01-01"                     # unchanged version keeps its date
    assert a3["since"] != "2026-01-01" and "since_base" not in a3  # watched update
    assert c.get("since_base")                              # new device: not an update
    assert (tmp_path / "d" / "threat_board" / "since.json").exists()
