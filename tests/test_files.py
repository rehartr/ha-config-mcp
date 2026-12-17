import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))
from files import DEFAULT_DENY_PATTERNS, PolicyError, Sandbox  # noqa: E402


@pytest.fixture
def box(tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "packages").mkdir(parents=True)
    (cfg / ".storage").mkdir()
    (cfg / "esphome").mkdir()
    (cfg / "configuration.yaml").write_text("a: 1\nb: !secret pw\n")
    (cfg / "secrets.yaml").write_text("pw: hunter2\n")
    (cfg / "Secrets.YAML").write_text("pw: hunter2\n")
    (cfg / "esphome" / "secrets.yaml").write_text("wifi: x\n")
    (cfg / ".storage" / "auth").write_text("{}")
    (cfg / "packages" / "lights.yaml").write_text("light: porch\n" * 10)
    (cfg / "home-assistant_v2.db").write_bytes(b"\x00\x01")
    (cfg / "big.yaml").write_text("x" * 5000)
    (tmp_path / "outside.txt").write_text("nope")
    os.symlink(tmp_path / "outside.txt", cfg / "escape.txt")
    os.symlink(cfg / "secrets.yaml", cfg / "sneaky.yaml")
    os.symlink(cfg / ".storage", cfg / "storage_link")
    return Sandbox(cfg, DEFAULT_DENY_PATTERNS, max_file_bytes=4096)


@pytest.mark.parametrize("path", [
    "secrets.yaml", "Secrets.YAML", "esphome/secrets.yaml", ".storage/auth", ".storage",
    "sneaky.yaml", "storage_link/auth", "escape.txt", "../outside.txt", "/etc/passwd",
    "home-assistant_v2.db", "packages/../secrets.yaml", "~/x",
])
def test_refused(box, path):
    with pytest.raises(PolicyError):
        box.read(path, 1, 100)


def test_read_ok_and_prefixes(box):
    for p in ["configuration.yaml", "/config/configuration.yaml", "/homeassistant/configuration.yaml"]:
        r = box.read(p, 1, 100)
        assert r["path"] == "configuration.yaml" and "!secret pw" in r["content"]


def test_paging(box):
    r = box.read("packages/lights.yaml", 3, 4)
    assert (r["start_line"], r["end_line"], r["total_lines"], r["more"]) == (3, 6, 10, True)


def test_size_limit(box):
    with pytest.raises(PolicyError, match="limit"):
        box.read("big.yaml", 1, 10)


def test_listing_hides_denied(box):
    names = {e["path"] for e in box.list_dir(".", recursive=True, max_entries=1000)["entries"]}
    assert "configuration.yaml" in names and "packages/lights.yaml" in names
    for bad in ["secrets.yaml", "Secrets.YAML", ".storage", "esphome/secrets.yaml", "sneaky.yaml",
                "escape.txt", "storage_link", "home-assistant_v2.db"]:
        assert bad not in names


def test_search_skips_denied(box):
    assert box.search("hunter2", ".", "*", False, False, 100)["matches"] == []
    hits = box.search("porch", ".", "*.yaml", False, False, 3)
    assert len(hits["matches"]) == 3 and hits["truncated"]


def test_custom_anchored_pattern(tmp_path):
    cfg = tmp_path / "c"
    (cfg / "a" / "b").mkdir(parents=True)
    (cfg / "a" / "b" / "f.yaml").write_text("x")
    (cfg / "b").mkdir()
    (cfg / "b" / "f.yaml").write_text("x")
    box = Sandbox(cfg, ["a/b"], 4096)
    with pytest.raises(PolicyError):
        box.read("a/b/f.yaml", 1, 1)
    assert box.read("b/f.yaml", 1, 1)["content"]
