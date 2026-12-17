import hashlib
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))
from files import DEFAULT_DENY_PATTERNS, PolicyError, Sandbox  # noqa: E402
from writes import Writer  # noqa: E402


@pytest.fixture
def env(tmp_path):
    cfg = tmp_path / "cfg"
    for d in ["packages", "automations", "dashboards", "custom_components", ".storage"]:
        (cfg / d).mkdir(parents=True)
    (cfg / "configuration.yaml").write_text("a: 1\n")
    (cfg / "secrets.yaml").write_text("pw: x\n")
    (cfg / "packages" / "old.yaml").write_text("old: 1\n")
    (tmp_path / "outside").mkdir()
    os.symlink(tmp_path / "outside", cfg / "packages" / "linkdir")
    os.symlink(cfg / "secrets.yaml", cfg / "packages" / "linkfile.yaml")
    sb = Sandbox(cfg, DEFAULT_DENY_PATTERNS, 4096)
    return cfg, sb, Writer(sb, ["packages", "automations", "dashboards"], [".yaml", ".yml"])


GOOD = "# hi\nsensor:\n  - name: x\n    state: !secret pw\nfoo: !include bar.yaml\n"


def test_create(env):
    cfg, _, w = env
    r = w.write("packages/new.yaml", GOOD, False, None)
    assert r["status"] == "created" and (cfg / "packages" / "new.yaml").read_text() == GOOD
    r = w.write("/config/automations/sub/a.yaml", "a: 1\n", False, None)
    assert (cfg / "automations" / "sub" / "a.yaml").exists()


@pytest.mark.parametrize("path", [
    "configuration.yaml", "secrets.yaml", "packages/secrets.yaml", ".storage/x.yaml",
    "custom_components/x.yaml", "packages/../configuration.yaml", "packages/x.py", "packages/x.txt",
    "/etc/x.yaml", "~/x.yaml", "packages/linkdir/x.yaml", "packages/linkfile.yaml",
    "packages/.hidden.yaml", "packages", "PACKAGES/../secrets.yaml", "",
])
def test_refused_paths(env, path):
    _, _, w = env
    with pytest.raises(PolicyError):
        w.write(path, "a: 1\n", True, None)


def test_outside_untouched(env, tmp_path):
    assert not any((tmp_path / "outside").iterdir())


def test_invalid_yaml(env):
    _, _, w = env
    with pytest.raises(PolicyError, match="valid YAML"):
        w.write("packages/bad.yaml", "a: [1, 2\n", False, None)
    assert not (env[0] / "packages" / "bad.yaml").exists()


def test_overwrite_rules_and_backup(env):
    cfg, sb, w = env
    with pytest.raises(PolicyError, match="already exists"):
        w.write("packages/old.yaml", "new: 2\n", False, None)
    with pytest.raises(PolicyError, match="changed"):
        w.write("packages/old.yaml", "new: 2\n", True, "deadbeef")
    sha = sb.read("packages/old.yaml", 1, 10)["sha256"]
    assert sha == hashlib.sha256(b"old: 1\n").hexdigest()
    r = w.write("packages/old.yaml", "new: 2\n", True, sha)
    assert r["status"] == "replaced"
    assert (cfg / "packages" / "old.yaml").read_text() == "new: 2\n"
    assert (cfg / r["backup"]).read_text() == "old: 1\n"
    assert r["backup"].startswith(".config_files_mcp_backups/")
    # no temp files left behind
    assert [p.name for p in (cfg / "packages").iterdir() if p.name.startswith(".cfmcp-")] == []


def test_size_limit(env):
    _, _, w = env
    with pytest.raises(PolicyError, match="limit"):
        w.write("packages/big.yaml", "a: '" + "x" * 600_000 + "'\n", False, None)
