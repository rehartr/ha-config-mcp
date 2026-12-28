import asyncio
import json
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))

import inventory as inv  # noqa: E402
from inv_unifi import Unifi, UnifiError, fingerprint, norm_client, norm_device, norm_known  # noqa: E402

NOW = 1_800_000_000
GW, SW, AP = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
TV, LAMP, PHONE, GONE = "00:00:5e:00:53:10", "00:00:5e:00:53:11", "00:00:5e:00:53:12", "00:00:5e:00:53:13"


def reg(id, name, idents=(), macs=(), **kw):
    return {"id": id, "name": name, "name_by_user": None, "identifiers": [list(i) for i in idents],
            "connections": [["mac", m] for m in macs], "area_id": None, "model": None, "manufacturer": None,
            "sw_version": None, "disabled_by": None, **kw}


REG = [
    reg("d1", "Lamp", [("meross_lan", "abc")], [LAMP], area_id="den", sw_version="4.3.5", model="mss510"),
    reg("d1a", "Left door", [("meross_lan", "abc_1")]),
    reg("d2", "zb plug", [("mqtt", "zigbee2mqtt_0x00000000000000aa")], sw_version="Zigbee2MQTT 2.0"),
    reg("d3", "Shade", [("hunterdouglas_powerview", 7)], area_id="den"),
    reg("d4", "Node", [("zwave_js", "123-9"), ("zwave_js", "123-9-1:2:3")], sw_version="1.2"),
    reg("d5", "Airplay thing", [("apple_tv", "x")], ["00:00:5e:00:53:99"], sw_version="27.3"),
]
AREAS = {"den": "Den"}
CFG = {
    "vlans": [{"id": 1, "name": "Gateway", "net": "192.0.2.0/28"}, {"id": 25, "name": "Main", "net": "198.51.100.0/24"}],
    "rules": [{"cat": "tv", "match": "TV"}, {"cat": "env", "match": "Lamp"}],
    "generic_names": ["iPhone"],
    "devices": {TV: {"name": "Den TV", "also": ["00:00:5e:00:53:20"], "board": "Big TV"}, "pv7": {"min_open": 22}},
    "manual": [{"name": "Front lock", "connection": "matter", "parent": "home", "cats": ["matter"]},
               {"name": "Matter", "hub": "home", "connection": "matter"}],
}


def console():
    dev = [
        {"mac": GW, "type": "udm", "name": "Gate", "state": 1, "version": "6.1", "ip": "192.0.2.1",
         "uplink": {"rx_bytes-r": 125000, "tx_bytes-r": 12500}},
        {"mac": SW, "type": "usw", "name": "Switch", "state": 1, "version": "7.1", "ip": "192.0.2.2",
         "uplink": {"uplink_mac": GW, "uplink_remote_port": 1}, "port_table": [{"port_idx": 3, "poe_power": "4.1"}]},
        {"mac": AP, "type": "uap", "name": "Hall AP", "state": 1, "version": "8.1", "ip": "192.0.2.3",
         "uplink": {"uplink_mac": SW, "uplink_remote_port": 3}},
    ]
    sta = [
        {"mac": TV, "name": "tv-raw", "ip": "198.51.100.5", "is_wired": True, "sw_mac": SW, "sw_port": 9,
         "wired-tx_bytes-r": 1250, "wired-rx_bytes-r": 125, "last_seen": NOW},
        {"mac": LAMP, "ip": "198.51.100.6", "is_wired": False, "ap_mac": AP, "signal": -61, "last_seen": NOW},
        {"mac": PHONE, "name": "iPhone", "hostname": "iPhone", "ip": "198.51.100.7", "ap_mac": AP, "last_seen": NOW},
    ]
    known = sta + [{"mac": GONE, "name": "Old tablet", "last_seen": NOW - 86400, "last_uplink_mac": AP},
                   {"mac": "00:00:5e:00:53:14", "name": "Ancient", "last_seen": NOW - 40 * 86400}]
    by = lambda f, rows: {r["mac"]: r for r in map(f, rows)}  # noqa: E731
    return {"clients": by(norm_client, sta), "known": by(norm_known, known), "devices": by(norm_device, dev)}


def store():
    return {"names": {}, "versions": {}, "contacts": {}, "raw": {}, "where": {}}


def run(uni=None, st=None, cfg=CFG, **kw):
    return {i["k"]: i for i in inv.build(REG, AREAS, cfg, console() if uni is None else uni, st or store(), NOW, **kw)}


def test_topology_links_and_vlans():
    r = run()
    assert (r[SW]["hub"], r[SW]["p"], r[SW]["l"]) == ("core", "udm", "eth")
    assert r[AP]["p"] == "core" and r[AP]["l"] == "poe" and r[AP]["g"] == ["net"]
    assert r[TV]["p"] == "core" and r[TV]["l"] == "eth" and r[TV]["v"] == 25
    assert r[LAMP]["p"] == r[AP]["hub"] and r[LAMP]["l"] == "wifi" and r[LAMP]["a"] == "Den"
    assert r[GW]["p"] is None and r[GW]["v"] == 1


def test_names_categories_and_firmware():
    r = run(board={"big tv": "9.9"})
    assert r[TV]["n"] == "Den TV" and r[TV]["g"] == ["tv"] and r[TV]["f"] == "9.9" and "fs" not in r[TV]
    assert r[LAMP]["g"] == ["meross", "env"]
    assert r[LAMP]["h"] == ["d1", "d1a"]  # the channel device's controls come along
    assert r[PHONE]["n"] == "Contact 01" and r[PHONE]["g"] == ["un"] and r[PHONE]["md"] == "iPhone"
    assert r["0x00000000000000aa"]["f"] == "" and r["zw9"]["f"] == "1.2"
    assert r["pv7"]["mn"] == 22
    assert "00:00:5e:00:53:99" not in r  # not on this network
    assert r["xmatter"]["hub"] == "home" and r["xfrontlock"]["p"] == "home"


def test_matter_devices_are_found():
    node = lambda n, end="MatterNodeDevice": ("matter", f"deviceid_00AA-{n:016X}-{end}")  # noqa: E731
    regs = [reg("m1", "LWR", [node(18), ("matter", "serial_x")], name_by_user="Den Lamp Sensor", area_id="den", sw_version="1.0"),
            reg("m2", "Bridged bulb", [node(5, "3")]), reg("m3", "Lock", [node(6)]), reg("m4", "Odd", [("matter", "serial_y")])]
    cfg = {**CFG, "manual": [{**CFG["manual"][0], "link": ["matter|Lock"]}, CFG["manual"][1]]}
    go = lambda c: {i["k"]: i for i in inv.build(regs, AREAS, c, console(), store(), NOW)}  # noqa: E731
    r = go(cfg)
    assert (r["mt18"]["n"], r["mt18"]["p"], r["mt18"]["l"], r["mt18"]["a"], r["mt18"]["f"]) == ("Den Lamp Sensor", "home", "matter", "Den", "1.0")
    assert r["mt18"]["g"] == ["matter", "env"] and r["mt18"]["h"] == ["m1"]
    assert "mt5e3" in r and "mt6" not in r and r["xfrontlock"]["h"] == ["m3"]  # linked by hand: listed once
    assert go({**CFG, "manual": []})["mt6"]["p"] == "core"


def test_offline_kept_30_days():
    r = run()
    assert r[GONE]["off"] and r[GONE]["n"] == "Old tablet"
    assert "00:00:5e:00:53:14" not in r


def test_offline_device_keeps_its_last_place():
    st, uni = store(), console()
    run(uni, st)
    uni["known"][LAMP].update(online=False, on_mac="")
    del uni["clients"][LAMP]
    r = run(uni, st)
    assert r[LAMP]["off"] and r[LAMP]["p"] == r[AP]["hub"]


def test_second_port_merges():
    uni = console()
    uni["clients"]["00:00:5e:00:53:20"] = {**uni["clients"][TV], "mac": "00:00:5e:00:53:20"}
    r = run(uni)
    assert "00:00:5e:00:53:20" not in r and r[TV]["n"] == "Den TV"


def test_dashboard_name_until_ha_name_changes():
    st = store()
    run(st=st)
    st["names"][LAMP] = "Reading lamp"
    assert run(st=st)[LAMP]["n"] == "Reading lamp"
    REG[0]["name_by_user"] = "Floor lamp"
    try:
        assert run(st=st)[LAMP]["n"] == "Floor lamp"
    finally:
        REG[0]["name_by_user"] = None


def test_without_unifi():
    r = run({})
    assert r[LAMP]["l"] == "wifi" and not r[LAMP]["off"]
    assert r["0x00000000000000aa"]["l"] == "zb"


@pytest.fixture
def box(tmp_path):
    v = inv.Inventory({"supervisor_token": "t", "root": str(tmp_path), "state_dir": str(tmp_path / "d"),
                       "unifi_host": "192.0.2.1", "unifi_username": "u", "unifi_password": "p"})
    v.sent, v.now = {}, console()

    async def state(e, s, a):
        v.sent[e] = (s, a)
        return True

    async def poll(slow):
        v.uni, v.status = v.now, {"ok": True, "code": "ok", "text": ""}
    v._state, v.poll, v.reg, v.areas = state, poll, REG, AREAS
    v.config = lambda: CFG
    return v


def ids(v):
    n = v.sent["sensor.device_inventory"][1]["parts"]
    return [i["n"] for k in range(1, n + 1) for i in v.sent[f"sensor.device_inventory_{k}"][1]["items"]]


def test_joins_leaves_and_log(box, monkeypatch):
    monkeypatch.setattr(inv.time, "time", lambda: NOW)

    async def go():
        await box.update()
        assert "Den TV" in ids(box) and box.sent["sensor.device_inventory"][1]["log"] == []
        c = box.now["clients"]
        c["00:00:5e:00:53:30"] = {**c[TV], "mac": "00:00:5e:00:53:30", "alias": "New plug"}
        await box.update()
        assert "New plug" in ids(box)
        assert box.sent["sensor.device_inventory"][1]["log"][0][:3] == ["+", "00005e005330", "New plug joined"]
        del c["00:00:5e:00:53:30"]
        await box.update()
        assert "New plug" not in ids(box)
        rev = box.sent["sensor.device_inventory"][1]["rev"]
        await box.update()
        assert box.sent["sensor.device_inventory"][1]["rev"] == rev  # nothing changed, nothing sent
        assert all(box.sent[f"sensor.device_inventory_{n + 1}"][1]["rev"] == rev for n in range(box.chunks))
    asyncio.run(go())


def test_chunks_stay_under_the_recorder_limit(box, monkeypatch):
    monkeypatch.setattr(inv.time, "time", lambda: NOW)
    c = box.now["clients"]
    for n in range(200):
        m = f"00:00:5e:00:54:{n:02x}"
        c[m] = {**c[TV], "mac": m, "alias": f"A device with a rather long name {n}"}

    async def go():
        await box.update()
        assert len(ids(box)) > 200
        assert all(len(json.dumps(a).encode()) < 16000 for e, (_, a) in box.sent.items() if e[-1].isdigit())
    asyncio.run(go())


def test_requests_from_the_dashboard(box, monkeypatch):
    monkeypatch.setattr(inv.time, "time", lambda: NOW)

    async def no():
        pass
    box.refresh_registry = no

    async def go():
        await box.update()
        i = "00005e005311"
        await box.handle({"action": "set_version", "id": i, "version": "9"})
        assert box.store["versions"] == {}  # HA reports this one's version
        phone = "00005e005312"
        await box.handle({"action": "set_version", "id": phone, "version": "<script>"})
        assert box.store["versions"] == {}
        await box.handle({"action": "set_version", "id": phone, "version": "26.1"})
        await box.handle({"action": "rename", "id": phone, "name": "Guest <b>"})
        assert box.store["names"] == {}
        await box.handle({"action": "rename", "id": phone, "name": " Guest  phone "})
        await box.update()
        assert "Guest phone" in ids(box)
        it = next(x for x in box.items if x["n"] == "Guest phone")
        assert it["f"] == "26.1"
        await box.handle({"action": "detail", "id": i})
        assert box.sent["sensor.device_inventory_detail"][1]["id"] == i
        await box.handle({"action": "watch"})
        await box.update()
        assert box.sent["sensor.device_inventory_live"][1]["r"]["00005e005310"] == [10, 1]
        assert box.sent["sensor.device_inventory_live"][1]["wan"] == [1000.0, 100.0]
    asyncio.run(go())


# ---------------------------------------------------------------- the console client, over real TLS
def make_cert(d, name):
    key, crt = d / f"{name}.key", d / f"{name}.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
                    "-keyout", str(key), "-out", str(crt)], check=True, capture_output=True)
    return crt, key


@pytest.fixture
def serve(tmp_path):
    seen, servers = [], []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def out(self, code, body, **h):
            self.send_response(code)
            for k, v in h.items():
                self.send_header(k.replace("_", "-"), v)
            b = json.dumps(body).encode()
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(("POST", self.path))
            self.out(200 if body["password"] == "right" else 403, {}, Set_Cookie="TOKEN=abc; Path=/; Secure; HttpOnly")

        def do_GET(self):
            seen.append(("GET", self.path))
            if "TOKEN=abc" not in (self.headers.get("Cookie") or ""):
                return self.out(401, {})
            self.out(200, {"data": [{"mac": TV, "is_wired": True}]})

    def start(name, port=0):
        crt, key = make_cert(tmp_path, name)
        s = HTTPServer(("127.0.0.1", port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        return s
    yield start, seen
    for s in servers:
        s.shutdown()
        s.server_close()


def test_console_sign_in_and_pinning(serve):
    start, seen = serve
    one = start("one")
    port, pins = one.server_port, []

    async def go():
        u = Unifi(f"127.0.0.1:{port}", "u", "right", on_pin=pins.append)
        assert TV in await u.clients()
        assert len(pins) == 1 and [m for m, _ in seen] == ["POST", "GET"]
        await u.close()

        two = start("two")  # another certificate: the password must not be sent
        seen.clear()
        x = Unifi(f"127.0.0.1:{two.server_port}", "u", "right", pin=pins[0], on_pin=pins.append)
        with pytest.raises(UnifiError) as e:
            await x.clients()
        assert e.value.code == "cert" and seen == [] and x.offered
        assert fingerprint(x.offered) != fingerprint(pins[0])
        assert x.accept_offered() and TV in await x.clients()
        await x.close()

        bad = Unifi(f"127.0.0.1:{port}", "u", "wrong", pin=pins[0])
        seen.clear()
        for _ in range(3):  # one try only, then it waits
            with pytest.raises(UnifiError) as e:
                await bad.clients()
            assert e.value.code == "login"
        assert len(seen) == 1
    asyncio.run(go())


def test_console_offline():
    async def go():
        with pytest.raises(UnifiError) as e:
            await Unifi("127.0.0.1:9", "u", "p").clients()
        assert e.value.code == "offline"
    t = time.monotonic()
    asyncio.run(go())
    assert time.monotonic() - t < 5


# ---- reclassify, remove, restore

LAMP_DEVS = ["d1", "d1a"]


@pytest.fixture
def ha(box, tmp_path, monkeypatch):
    """The box with a pretend Home Assistant behind it."""
    monkeypatch.setattr(inv.time, "time", lambda: NOW)
    (tmp_path / "configuration.yaml").write_text("automation: !include_dir_merge_list automations/\nscene: !include scenes.yaml\n")
    (tmp_path / "automations").mkdir()
    box.reg = json.loads(json.dumps(REG))
    box.calls, box.refuse, box.valid, box.ents = [], set(), "valid", []
    box.related = {}

    async def call(kind, **a):
        box.calls.append((kind, a))
        if kind == "config/entity_registry/list":
            return box.ents
        if kind == "search/related":
            return box.related
        if kind == "get_config":
            return {"time_zone": "UTC"}
        if kind == "lovelace/dashboards/list":
            return []
        if kind == "lovelace/config":
            raise RuntimeError("config_not_found")
        d = next((d for d in box.reg if d["id"] == a["device_id"]), None)
        if kind == "config/device_registry/remove":
            if a["device_id"] in box.refuse:
                raise RuntimeError("rejected by integration")
            box.reg.remove(d)
        elif kind == "config/device_registry/update":
            d["disabled_by"] = a["disabled_by"]

    async def post(path):
        box.calls.append((path, {}))
        return {"result": box.valid, "errors": "bad"}

    async def name(e):
        return e

    async def no():
        pass
    box._call, box._post, box._name, box.refresh_registry = call, post, name, no
    return box


def said(b):
    return b.sent["sensor.device_inventory_remove"]


def test_reclassify(ha):
    async def go():
        await ha.update()
        i = "00005e005312"
        await ha.handle({"action": "reclassify", "id": i, "cats": ["<b>"]})
        assert ha.store["cats"] == {}
        await ha.handle({"action": "reclassify", "id": i, "cats": ["tv", "media"]})
        await ha.update()
        it = next(x for x in ha.items if x["id"] == i)
        assert it["g"] == ["tv", "media"] and it["gs"] == 1
        await ha.handle({"action": "reclassify", "id": i, "cats": []})
        await ha.update()
        assert next(x for x in ha.items if x["id"] == i)["g"] == ["un"]
    asyncio.run(go())


def test_remove_unused_device_and_restore(ha):
    async def go():
        await ha.update()
        i = next(x["id"] for x in ha.items if x["k"] == LAMP)
        ha.refuse = {"d1a"}
        await ha.handle({"action": "remove", "id": i, "req": "r1"})
        step, a = said(ha)
        assert (step, a["req"], a["deleted"], a["disabled"]) == ("done", "r1", 1, 1)
        await ha.update()  # UniFi still sees it
        assert LAMP in ha.now["clients"] and not any(x["k"] == LAMP for x in ha.items)
        assert ha.sent["sensor.device_inventory"][1]["removed"][0][0] == i
        # its integration adds it again: switched off, once
        ha.reg.append({**json.loads(json.dumps(REG[0])), "id": "new"})
        await ha._keep_out()
        assert ha.reg[-1]["disabled_by"] == "user"
        n = len(ha.calls)
        await ha._keep_out()
        assert len(ha.calls) == n
        await ha.handle({"action": "restore", "id": i})
        assert ha.reg[-1]["disabled_by"] is None and ha.store["removed"] == {}
        await ha.update()
        assert any(x["k"] == LAMP for x in ha.items)
    asyncio.run(go())


def test_remove_asks_again_when_it_is_used(ha, tmp_path):
    f = tmp_path / "automations" / "a.yaml"
    f.write_text(YAML)
    ha.ents = [{"entity_id": "light.lamp", "device_id": "d1", "id": "e1"}]

    async def go():
        await ha.update()
        i = next(x["id"] for x in ha.items if x["k"] == LAMP)
        await ha.handle({"action": "remove", "id": i, "req": "r"})
        step, a = said(ha)
        assert step == "confirm" and a["entities"] == 1 and len(a["edits"]) == 3
        assert f.read_text() == YAML and ha.store["removed"] == {} and len(ha.reg) == len(REG)
        await ha.handle({"action": "remove", "id": i, "req": "r", "confirm": "wrong"})
        assert said(ha)[0] == "confirm" and f.read_text() == YAML
        # Home Assistant's check fails: files back, nothing removed
        ha.valid = "invalid"
        await ha.handle({"action": "remove", "id": i, "req": "r", "confirm": a["token"]})
        assert said(ha)[0] == "failed" and f.read_text() == YAML and len(ha.reg) == len(REG)
        ha.valid = "valid"
        await ha.handle({"action": "remove", "id": i, "req": "r", "confirm": a["token"]})
        assert said(ha)[0] == "done" and said(ha)[1]["files"] == ["automations/a.yaml"]
        assert "light.lamp\n" not in f.read_text() and ("services/automation/reload", {}) in ha.calls
        assert not any(d["id"] in LAMP_DEVS for d in ha.reg)
        assert any(p.read_text() == YAML for p in (tmp_path / ".config_files_mcp_backups").rglob("a.yaml"))
    asyncio.run(go())


def test_remove_reports_uses_outside_the_files(ha):
    ha.related = {"automation": ["automation.made_in_ui"], "area": ["x"]}

    async def go():
        await ha.update()
        i = next(x["id"] for x in ha.items if x["k"] == LAMP)
        await ha.handle({"action": "remove", "id": i})
        assert said(ha)[0] == "confirm" and said(ha)[1]["manual"][0][1] == "automation.made_in_ui"
        hub = next(x["id"] for x in ha.items if x.get("hub"))
        ha.sent.clear()
        await ha.handle({"action": "remove", "id": hub})
        assert "sensor.device_inventory_remove" not in ha.sent
    asyncio.run(go())


YAML = """# ==========================
# Lights
# ==========================

- alias: Evening
  triggers:
    - trigger: sun
      event: sunset
    - trigger: state
      entity_id: light.lamp
  actions:
    # both lamps
    - action: light.turn_on
      target:
        entity_id:
          - light.lamp  # the tall one
          - light.lamp_2
    - choose:
        - conditions: "{{ is_state('sun.sun', 'below_horizon') }}"
          sequence:
            - action: light.turn_off
              target: {entity_id: light.lamp}
"""
