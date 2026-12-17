"""Threat Board: security notes for Home Assistant apps, from GitHub.

Apps have no CVE feed of their own, so for each app we know about we read:
  - its changelog (or GitHub releases) and flag any release NEWER than the
    installed one that mentions security, a CVE, a GHSA id or a vulnerability;
  - the upstream project's published GitHub security advisories, shown only
    while the app has an update waiting (we can't map upstream versions to
    app versions, so the advisory is a "check this update" hint).
Public, read-only, unauthenticated calls; results cached for the sweep interval.
"""

from __future__ import annotations

import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from tb_feeds import first_sentence, vcmp

log = logging.getLogger("config_files_mcp.threat_board")

RAW = "https://raw.githubusercontent.com/"
API = "https://api.github.com/repos/"
UA = {"User-Agent": "ha-threat-board/0.4", "Accept": "application/vnd.github+json"}

# hassio slug -> where its release notes live. changelog = owner/repo/branch/path.
APPS: dict[str, dict] = {
    "core_mosquitto": {"changelog": "home-assistant/addons/master/mosquitto/CHANGELOG.md",
                       "upstream": ["eclipse-mosquitto/mosquitto"]},
    "core_configurator": {"changelog": "home-assistant/addons/master/configurator/CHANGELOG.md"},
    "core_ssh": {"changelog": "home-assistant/addons/master/ssh/CHANGELOG.md"},
    "core_matter_server": {"changelog": "home-assistant/addons/master/matter_server/CHANGELOG.md",
                           "upstream": ["matter-js/matterjs-server"]},
    "core_zwave_js": {"changelog": "home-assistant/addons/master/zwave_js/CHANGELOG.md",
                      "upstream": ["zwave-js/zwave-js"]},
    "core_speech-to-phrase": {"changelog": "home-assistant/addons/master/speech_to_phrase/CHANGELOG.md"},
    "a0d7b954_zwavejs2mqtt": {"releases": "hassio-addons/addon-zwave-js-ui",
                              "upstream": ["zwave-js/zwave-js-ui"]},
    "db21ed7f_netalertx": {"changelog": "alexbelgium/hassio-addons/master/netalertx/CHANGELOG.md",
                           "upstream": ["jokob-sk/NetAlertX"]},
    "96b74cf5_sniff_test": {"releases": "ha-barkley/ha-barkley"},
    "45df7312_zigbee2mqtt": {"changelog": "zigbee2mqtt/hassio-zigbee2mqtt/master/zigbee2mqtt/CHANGELOG.md"},
    "5c53de3b_esphome": {"changelog": "esphome/home-assistant-addon/main/esphome/CHANGELOG.md"},
}

SEC = re.compile(r"\b(security|CVE-\d{4}-\d{4,}|GHSA(-\w{4}){3}|vulnerab\w*|exploit\w*|"
                 r"authentication bypass|privilege escalation|remote code execution|XSS|cross-site)\b", re.I)
HEAD = re.compile(r"^##\s+\[?v?(\d+(?:\.\d+)+(?:[-.]\w+)?)")


def clean(line: str) -> str:
    """Markdown line -> plain text."""
    line = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", line)
    line = re.sub(r"[`*_]", "", line)
    return re.sub(r"^\s*[-+]\s*", "", line).strip()


def changelog_sections(text: str) -> list[tuple[str, list[str]]]:
    """'## 1.2.3' sections -> [(version, lines)], newest first as written."""
    out: list[tuple[str, list[str]]] = []
    for line in (text or "").splitlines():
        m = HEAD.match(line)
        if m:
            out.append((m.group(1), []))
        elif out:
            out[-1][1].append(line)
    return out


def security_lines(lines: list[str]) -> list[str]:
    return [clean(x) for x in lines if SEC.search(x) and clean(x)]


class GitHubNotes:
    def __init__(self, data_dir: Path):
        self.path = data_dir / "threat_board" / "github.json"
        try:
            self.cache = json.loads(self.path.read_text()) if self.path.exists() else {}
        except ValueError:
            self.cache = {}
        self.status = ""

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cache))
        tmp.replace(self.path)

    async def _get(self, client: httpx.AsyncClient, url: str, max_age_h: float, as_json: bool):
        hit = self.cache.get(url)
        if hit and time.time() - hit["at"] < max_age_h * 3600:
            return hit["body"]
        try:
            r = await client.get(url, headers=UA, timeout=30)
            if r.status_code == 403 and "rate limit" in r.text.lower():
                self.status = "rate limited"
                raise httpx.HTTPError("rate limited")
            r.raise_for_status()
            body = r.json() if as_json else r.text
            if as_json and isinstance(body, list):  # keep only what we use
                body = [{k: b.get(k) for k in ("tag_name", "name", "body", "html_url", "draft", "prerelease",
                                               "ghsa_id", "cve_id", "summary", "severity", "published_at",
                                               "withdrawn_at")} for b in body]
            self.cache[url] = {"at": time.time(), "body": body}
            self.status = self.status or "ok"
            return body
        except (httpx.HTTPError, ValueError) as e:
            log.warning("GitHub fetch failed for %s: %s", url, e)
            if not self.status:
                self.status = "error"
            return hit["body"] if hit else None

    async def notes(self, client: httpx.AsyncClient, slug: str, name: str, installed: str,
                    latest: str, max_age_h: float) -> list[dict]:
        src = APPS.get(slug)
        if not src or not installed:
            return []
        found: list[dict] = []
        tag = re.sub(r"[^a-z0-9]+", "-", slug.split("_", 1)[-1].lower()).strip("-")

        def note(ver: str, lines: list[str], url: str) -> None:
            found.append({
                "id": f"NOTE-{tag}-{ver}", "label": f"v{ver} NOTE", "sev": "NOTE", "score": None,
                "fixed": ver, "src": "GitHub", "note": True,
                "sum": first_sentence(" ".join(lines[:2]), 220),
                "links": [["Release notes (GitHub)", url]],
            })

        if src.get("changelog"):
            owner, repo, branch, path = src["changelog"].split("/", 3)
            text = await self._get(client, RAW + src["changelog"], max_age_h, False)
            html = f"https://github.com/{owner}/{repo}/blob/{branch}/{path}"
            for ver, lines in changelog_sections(text or "")[:40]:
                if vcmp(ver, installed) <= 0:
                    continue
                hits = security_lines(lines)
                if hits:
                    note(ver, hits, html)
        if src.get("releases"):
            rel = await self._get(client, f"{API}{src['releases']}/releases?per_page=30", max_age_h, True)
            for r in rel or []:
                ver = (r.get("tag_name") or "").lstrip("v")
                if r.get("draft") or r.get("prerelease") or not ver or vcmp(ver, installed) <= 0:
                    continue
                hits = security_lines((r.get("body") or "").splitlines())
                if hits:
                    note(ver, hits, r.get("html_url") or f"https://github.com/{src['releases']}/releases")
        # Upstream advisories: only meaningful while an app update is waiting.
        if latest and vcmp(latest, installed) > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=180)).isoformat()
            for up in src.get("upstream", []):
                adv = await self._get(client, f"{API}{up}/security-advisories?state=published&per_page=20",
                                      max_age_h, True)
                for a in adv or []:
                    if a.get("withdrawn_at") or (a.get("published_at") or "") < cutoff:
                        continue
                    aid = a.get("cve_id") or a.get("ghsa_id")
                    if not aid:
                        continue
                    found.append({
                        "id": aid, "sev": (a.get("severity") or "unknown").upper().replace("MODERATE", "MEDIUM"),
                        "score": None, "fixed": latest, "src": "GitHub", "verify": True,
                        "sum": first_sentence(f"{up.split('/')[1]}: {a.get('summary') or ''}", 220),
                        "links": [["GitHub advisory", a.get("html_url") or f"https://github.com/{up}/security/advisories"]],
                        "upstream": True,
                    })
        return found
