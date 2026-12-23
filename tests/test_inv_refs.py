import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))

import inv_refs as refs  # noqa: E402
from files import Sandbox  # noqa: E402

CONF = """automation: !include_dir_merge_list automations/
#script: !include old.yaml
script: !include scripts.yaml
scene: !include scenes.yaml
homeassistant:
  packages: !include_dir_named packages
"""


def plan(tmp_path, files, *needles, **kw):
    for rel, text in {"configuration.yaml": CONF, **files}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return refs.plan(tmp_path, Sandbox(tmp_path, ["secrets.yaml"], 10**6), list(needles), **kw)


def new(p, rel):
    return p["files"][rel][1]


def test_only_files_in_use(tmp_path):
    use = "a:\n  sequence:\n    - action: light.turn_on\n      target: {entity_id: [light.a, light.b]}\n"
    p = plan(tmp_path, {"scripts.yaml": use, "old.yaml": use, "backups/x.yaml": use, "packages/secrets.yaml": use}, "light.a")
    assert list(p["files"]) == ["scripts.yaml"]
    assert new(p, "scripts.yaml") == use.replace("[light.a, light.b]", "[light.b]")


def test_similar_names_and_comments_are_left_alone(tmp_path):
    p = plan(tmp_path, {"scripts.yaml": "# light.a\na:\n  sequence:\n    - action: light.turn_on\n      target:\n"
                                        "        entity_id: [light.a_2, xlight.a]\n"}, "light.a")
    assert not p["edits"] and not p["manual"]


def test_conditions_and_templates_need_a_person(tmp_path):
    text = """- alias: One
  triggers:
    - trigger: state
      entity_id: binary_sensor.a
  conditions:
    - condition: state
      entity_id: binary_sensor.a
      state: "on"
  actions:
    - action: notify.me
      data:
        message: "{{ states('binary_sensor.a') }}"
"""
    p = plan(tmp_path, {"automations/one.yaml": text}, "binary_sensor.a")
    assert not p["files"] and not p["edits"]
    assert {m[2] for m in p["manual"]} == {"nothing else starts it, so it will never run", "a condition depends on it",
                                           "a template names it"}


def test_comma_list_scene_and_homekit(tmp_path):
    p = plan(tmp_path, {
        "scenes.yaml": "- name: Movie\n  entities:\n    light.a:\n      state: 'on'\n      brightness: 5\n    light.b: 'off'\n",
        "packages/p.yaml": "homekit:\n  filter:\n    include_entities:\n      - light.b\n      # the lamp\n      - light.a\n"
                           "  entity_config:\n    light.a:\n      name: Lamp\n"
                           "script:\n  x:\n    sequence:\n      - action: light.turn_on\n        entity_id: light.a, light.b\n",
    }, "light.a")
    assert not p["manual"] and p["kinds"] == {"scene", "homekit", "script"}
    assert new(p, "scenes.yaml") == "- name: Movie\n  entities:\n    light.b: 'off'\n"
    assert "light.a" not in new(p, "packages/p.yaml") and "entity_id: light.b\n" in new(p, "packages/p.yaml")


def test_shared_blocks(tmp_path):
    text = """- alias: One
  triggers: &t
    - trigger: state
      entity_id: &all [light.a, light.b]
  actions:
    - action: light.turn_on
      target:
        entity_id: *all
- alias: Two
  triggers: *t
  actions:
    - action: light.turn_off
      target: {entity_id: light.a}
    - delay: 5
"""
    p = plan(tmp_path, {"automations/one.yaml": text}, "light.a")
    assert new(p, "automations/one.yaml") == text.replace("[light.a, light.b]", "[light.b]").replace(
        "    - action: light.turn_off\n      target: {entity_id: light.a}\n", "")


def test_read_only_and_undo(tmp_path):
    use = "a:\n  sequence:\n    - action: light.turn_on\n      target: {entity_id: [light.a, light.b]}\n"
    p = plan(tmp_path, {"scripts.yaml": use}, "light.a", can_write=False)
    assert not p["files"] and p["manual"]
    p = plan(tmp_path, {"scripts.yaml": use}, "light.a")
    old = refs.apply(tmp_path, p["files"], ".b", "# Revised\n")
    assert (tmp_path / "scripts.yaml").read_text().startswith("# Revised\n")
    refs.undo(tmp_path, old)
    assert (tmp_path / "scripts.yaml").read_text() == use
