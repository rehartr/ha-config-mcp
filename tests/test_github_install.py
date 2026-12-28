import asyncio
import hashlib
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config_files_mcp" / "app"))
from files import DEFAULT_DENY_PATTERNS, PolicyError, Sandbox  # noqa: E402
from github_install import check_url, install  # noqa: E402
from writes import MAX_WRITE_BYTES, Writer  # noqa: E402

BASE = "https://raw.githubusercontent.com/me/repo/feature/x/config/"
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


@pytest.fixture
def env(tmp_path):
    for d in ["packages", "dashboards"]:
        (tmp_path / d).mkdir()
    (tmp_path / "packages" / "old.yaml").write_text("old: 1\n")
    return tmp_path, Writer(Sandbox(tmp_path, DEFAULT_DENY_PATTERNS, 4096), ["packages", "dashboards"], [".yaml"])


def run(w, files, served, owner="me", status=200):
    def handler(req):
        return httpx.Response(status, content=served[req.url.path.split("/config/")[1]], headers={"location": "https://evil.test/"})
    return asyncio.run(install(w, owner, files, httpx.MockTransport(handler)))


def item(path, body, **kw):
    return {"path": path, "url": BASE + path + "?token=SECRETTOKEN", "sha256": sha(body), **kw}


def test_new_and_replace(env, caplog):
    caplog.set_level("INFO")
    cfg, w = env
    a, b = b"a: !include x.yaml\n", b"new: 2\n"
    r = run(w, [item("dashboards/a.yaml", a), item("packages/old.yaml", b, replaces_sha256=sha(b"old: 1\n"))],
            {"dashboards/a.yaml": a, "packages/old.yaml": b})
    assert [f["status"] for f in r["files"]] == ["created", "replaced"]
    assert (cfg / "dashboards/a.yaml").read_bytes() == a and (cfg / "packages/old.yaml").read_bytes() == b
    assert (cfg / r["files"][1]["backup"]).read_text() == "old: 1\n"
    assert "SECRETTOKEN" not in str(r) and "SECRETTOKEN" not in caplog.text


@pytest.mark.parametrize("bad,served,match", [
    (item("packages/old.yaml", b"n: 1\n"), b"n: 1\n", "already exists"),
    (item("packages/old.yaml", b"n: 1\n", replaces_sha256="0" * 64), b"n: 1\n", "has changed"),
    (item("packages/b.yaml", b"n: 1\n"), b"tampered: 1\n", "does not match"),
    (item("packages/b.yaml", b"a: [1\n"), b"a: [1\n", "valid YAML"),
    (item("packages/b.yaml", b"\xff\xfe"), b"\xff\xfe", "UTF-8"),
    (item("packages/b.yaml", b"x"), b"x" * (MAX_WRITE_BYTES + 1), "write limit"),
])
def test_one_bad_file_writes_nothing(env, bad, served, match):
    cfg, w = env
    good = b"a: 1\n"
    with pytest.raises(PolicyError, match=match) as e:
        run(w, [item("packages/a.yaml", good), bad], {"packages/a.yaml": good, bad["path"]: served})
    assert "SECRETTOKEN" not in str(e.value)
    assert not (cfg / "packages/a.yaml").exists() and (cfg / "packages/old.yaml").read_text() == "old: 1\n"


@pytest.mark.parametrize("status", [302, 404, 500])
def test_no_redirects_or_errors(env, status):
    with pytest.raises(PolicyError, match=str(status)):
        run(env[1], [item("packages/a.yaml", b"a: 1\n")], {"packages/a.yaml": b"a: 1\n"}, status=status)


@pytest.mark.parametrize("path", ["configuration.yaml", "packages/secrets.yaml", "packages/../configuration.yaml", "packages/x.py"])
def test_same_folder_limits(env, path):
    with pytest.raises(PolicyError):
        run(env[1], [item(path, b"a: 1\n")], {path: b"a: 1\n"})


def test_duplicates_and_empty(env):
    f = item("packages/a.yaml", b"a: 1\n")
    for files in ([f, f], [], [f] * 26):
        with pytest.raises(PolicyError):
            run(env[1], files, {"packages/a.yaml": b"a: 1\n"})


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/me/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com.evil.test/me/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com@evil.test/me/repo/main/config/packages/a.yaml",
    "https://x@raw.githubusercontent.com/me/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com:8443/me/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com:bad/me/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com/other/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com/me/../other/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com/me/%2e%2e/other/repo/main/config/packages/a.yaml",
    "https://raw.githubusercontent.com/me/repo/main/config/packages/b.yaml",
    "https://raw.githubusercontent.com/me/repo/config/packages/a.yaml",
    "http://supervisor/core/api", "",
])
def test_bad_links(url):
    with pytest.raises(PolicyError):
        check_url(url, "packages/a.yaml", "me")


def test_no_owner_blocks_everything():
    with pytest.raises(PolicyError):
        check_url(BASE + "packages/a.yaml", "packages/a.yaml", "")
