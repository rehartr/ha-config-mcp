"""Threat Board feeds: CISA KEV, OSV.dev and NVD, plus version matching.

Only public, read-only JSON APIs are called. Nothing about the house is sent
anywhere except package names and version numbers to OSV (needed for its query).
NVD is queried by product (CPE) only; the version check happens here.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

log = logging.getLogger("config_files_mcp.threat_board")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/query"
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = {"User-Agent": "ha-threat-board/0.4"}
# Mac Admins' SOFA feeds: Apple's current OS releases, per major version.
SOFA = {
    "tvos": "https://raw.githubusercontent.com/macadmins/sofa/main/v2/tvos_data_feed.json",
    "ios": "https://raw.githubusercontent.com/macadmins/sofa/main/v1/ios_data_feed.json",
    "macos": "https://raw.githubusercontent.com/macadmins/sofa/main/v1/macos_data_feed.json",
}


# ---------------------------------------------------------------- versions

def vtuple(v: str) -> tuple:
    """'27.2.1' -> (27, 2, 1). Text parts are ignored; '2.14.4-1' -> (2, 14, 4, 1)."""
    return tuple(int(p) for p in re.findall(r"\d+", v or ""))


def vcmp(a: str, b: str) -> int:
    ta, tb = vtuple(a), vtuple(b)
    n = max(len(ta), len(tb))
    ta, tb = ta + (0,) * (n - len(ta)), tb + (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def _deb_part(a: str, b: str) -> int:
    """dpkg's comparison of one upstream/revision string ('~' sorts before everything)."""
    def order(c: str) -> int:
        return 0 if c.isdigit() else ord(c) if c.isalpha() else -1 if c == "~" else ord(c) + 256
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return (ac > bc) - (ac < bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not diff:
                diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def debcmp(a: str, b: str) -> int:
    """Debian package version compare (epoch:upstream-revision), like dpkg --compare-versions."""
    def split(v: str):
        ep, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(ep or 0), up, rev
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return (ea > eb) - (ea < eb)
    return _deb_part(ua, ub) or _deb_part(ra, rb)


_CV = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
       "UI": {"N": .85, "R": .62}, "C": {"H": .56, "L": .22, "N": 0}}


def cvss31(vector: str) -> float | None:
    """CVSS 3.x base score from its vector (Debian's OSV records carry only the vector)."""
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - _CV["C"][m["C"]]) * (1 - _CV["C"][m["I"]]) * (1 - _CV["C"][m["A"]])
        imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _CV["AV"][m["AV"]] * _CV["AC"][m["AC"]] * pr * _CV["UI"][m["UI"]]
        if imp <= 0:
            return 0.0
        raw = min(1.08 * (imp + expl), 10) if changed else min(imp + expl, 10)
        n = round(raw * 100000)
        return n / 100000.0 if n % 10000 == 0 else (n // 10000 + 1) / 10.0
    except (KeyError, ValueError):
        return None


def sev_of(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


def in_range(ver: str, m: dict) -> tuple[bool, str]:
    """Does version `ver` fall inside an NVD cpeMatch? Returns (affected, fix text)."""
    exact = m["criteria"].split(":")[5]
    if exact not in ("*", "-", ""):
        # A single listed version: only that exact version is affected.
        return vcmp(ver, exact) == 0, ""
    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    if not any((si, se, ei, ee)):
        return False, ""  # "all versions" with no bound: too vague to claim, skip
    if si and vcmp(ver, si) < 0:
        return False, ""
    if se and vcmp(ver, se) <= 0:
        return False, ""
    if ee:
        return (vcmp(ver, ee) < 0), ee
    if ei:
        return (vcmp(ver, ei) <= 0), f"later than {ei}"
    return False, ""


# ---------------------------------------------------------------- helpers

def _val(x) -> str:
    return str(x.get("Value", "")) if isinstance(x, dict) else str(x or "")


MS_SEV = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def parse_cvrf(doc: dict) -> list[dict]:
    """Microsoft CVRF (JSON) -> [{id, title, sev, score, fixes: {'26100': [ubr, kb]}}] for Windows builds."""
    out = []
    for v in doc.get("Vulnerability") or []:
        cid = v.get("CVE") or ""
        if not cid.startswith("CVE-"):
            continue
        fixes: dict[str, list] = {}
        for rem in v.get("Remediations") or []:
            if "hotpatch" in str(rem.get("SubType", "")).lower():
                continue  # hotpatch builds use their own numbering
            m = re.fullmatch(r"10\.0\.(\d{5})\.(\d+)", str(rem.get("FixedBuild") or "").strip())
            if not m:
                continue
            ubr = int(m.group(2))
            if ubr > fixes.get(m.group(1), [0])[0]:
                fixes[m.group(1)] = [ubr, re.sub(r"\D", "", _val(rem.get("Description")))[:9]]
        if not fixes:
            continue
        scores = [float(c["BaseScore"]) for c in v.get("CVSSScoreSets") or [] if c.get("BaseScore") is not None]
        score = max(scores) if scores else None
        words = [_val(t.get("Description")).lower() for t in v.get("Threats") or [] if t.get("Type") == 3]
        msev = next((MS_SEV[w] for w in ("critical", "important", "moderate", "low") if w in words), "")
        sev = sev_of(score) if score is not None else (msev or "UNKNOWN")
        out.append({"id": cid, "title": first_sentence(_val(v.get("Title"))), "sev": sev, "score": score,
                    "fixes": fixes})
    return out


def first_sentence(text: str, limit: int = 170) -> str:
    text = " ".join((text or "").split())
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    s = m.group(1) if m else text
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def nvd_severity(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity") or m.get("baseSeverity")
            if sev:
                return sev.upper(), d.get("baseScore")
    return "UNKNOWN", None


# ---------------------------------------------------------------- feeds

class Feeds:
    def __init__(self, data_dir: Path, nvd_api_key: str = ""):
        self.dir = data_dir / "threat_board"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.nvd_key = nvd_api_key
        self.kev: dict[str, dict] = {}
        self.kev_version = ""
        self.status: dict[str, str] = {}
        self._nvd_last = 0.0

    # --- CISA KEV --------------------------------------------------------
    async def load_kev(self, client: httpx.AsyncClient) -> None:
        cache = self.dir / "kev.json"
        data = None
        for url in (KEV_URL, KEV_MIRROR):
            try:
                r = await client.get(url, headers=UA, timeout=60)
                r.raise_for_status()
                data = r.json()
                cache.write_text(json.dumps(data))
                self.status["kev"] = "ok"
                break
            except (httpx.HTTPError, ValueError) as e:
                log.warning("KEV fetch from %s failed: %s", url, e)
        if data is None and cache.exists():
            data = json.loads(cache.read_text())
            self.status["kev"] = "cached"
        if data is None:
            self.status["kev"] = "unavailable"
            return
        self.kev_version = data.get("catalogVersion", "")
        self.kev = {v["cveID"]: v for v in data.get("vulnerabilities", [])}

    # --- OSV -------------------------------------------------------------
    async def osv(self, client: httpx.AsyncClient, ecosystem: str, package: str, version: str) -> list[dict]:
        """Open advisories for one package version. OSV does the version matching."""
        try:
            r = await client.post(OSV_URL, json={"package": {"name": package, "ecosystem": ecosystem},
                                                 "version": version}, headers=UA, timeout=60)
            r.raise_for_status()
            vulns = r.json().get("vulns", [])
            self.status["osv"] = "ok"
        except (httpx.HTTPError, ValueError) as e:
            log.warning("OSV query %s/%s failed: %s", ecosystem, package, e)
            self.status["osv"] = "error"
            return []
        out = []
        for v in vulns:
            aliases = v.get("aliases", [])
            cve = next((a for a in aliases if a.startswith("CVE-")), v["id"])
            fixed = ""
            for a in v.get("affected", []):
                if a.get("package", {}).get("name", "").lower() != package.lower():
                    continue
                for rg in a.get("ranges", []):
                    intro, fx = None, None
                    for ev in rg.get("events", []):
                        if "introduced" in ev:
                            intro = ev["introduced"]
                        if "fixed" in ev:
                            fx = ev["fixed"]
                            if (intro in (None, "0") or vcmp(version, intro) >= 0) and vcmp(version, fx) < 0:
                                fixed = fx
            sev = (v.get("database_specific") or {}).get("severity", "") or "UNKNOWN"
            sev = {"MODERATE": "MEDIUM"}.get(sev.upper(), sev.upper())
            links = [["Advisory", f"https://osv.dev/vulnerability/{v['id']}"]]
            if cve.startswith("CVE-"):
                links.insert(0, ["Full CVE record (NVD)", f"https://nvd.nist.gov/vuln/detail/{cve}"])
            out.append({
                "id": cve, "sev": sev, "score": None, "fixed": fixed,
                "sum": first_sentence(v.get("summary") or v.get("details", "")),
                "links": links, "src": "OSV",
            })
        return out

    async def debian(self, client: httpx.AsyncClient, release: str, src: str, installed: str,
                     candidate: str) -> list[dict]:
        """CVEs that a waiting Debian security update fixes: OSV records for this source
        package whose fixed version (for our release) is at or below the candidate."""
        eco = f"Debian:{release}"
        try:
            r = await client.post(OSV_URL, json={"package": {"name": src, "ecosystem": eco},
                                                 "version": installed}, headers=UA, timeout=60)
            r.raise_for_status()
            vulns = r.json().get("vulns", [])
            self.status["debian"] = "ok"
        except (httpx.HTTPError, ValueError) as e:
            log.warning("OSV query %s/%s failed: %s", eco, src, e)
            self.status["debian"] = "error"
            return []
        out = []
        for v in vulns:
            fixes = [ev["fixed"] for a in v.get("affected", [])
                     if a.get("package", {}).get("ecosystem") == eco and a["package"].get("name") == src
                     for rg in a.get("ranges", []) for ev in rg.get("events", []) if "fixed" in ev]
            fixes = [f for f in fixes if debcmp(f, installed) > 0 and debcmp(f, candidate) <= 0]
            if not fixes:
                continue  # not fixed yet, or not by the update that's waiting
            cve = re.sub(r"^DEBIAN-", "", v["id"]) if v["id"].startswith("DEBIAN-CVE-") else \
                next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v["id"])
            vec = next((x["score"] for x in v.get("severity", []) if x.get("type", "").startswith("CVSS_V3")), "")
            score = cvss31(vec) if vec else None
            links = [["Debian security tracker", f"https://security-tracker.debian.org/tracker/{cve}"]]
            if cve.startswith("CVE-"):
                links.insert(0, ["Full CVE record (NVD)", f"https://nvd.nist.gov/vuln/detail/{cve}"])
            out.append({"id": cve, "sev": sev_of(score), "score": score, "fixed": fixes[0],
                        "pkg": src, "src": "Debian",
                        "sum": first_sentence(v.get("summary") or v.get("details", "")) or
                        f"Security fix in Debian package {src}.", "links": links})
        return out

    # --- Microsoft monthly security updates (MSRC CVRF) -------------------
    async def msrc(self, client: httpx.AsyncClient, max_age_h: float, months: int = 4) -> dict:
        """{'builds': {'26100': 7462, ...}, 'vulns': [{id, title, sev, score, fixes: {'26100': [ubr, kb]}}]}
        from the last few monthly CVRF documents. Windows builds only (FixedBuild 10.0.NNNNN.UBR)."""
        cache = self.dir / "msrc.json"
        try:
            old = json.loads(cache.read_text()) if cache.exists() else {}
        except ValueError:
            old = {}
        if old and time.time() - old.get("_at", 0) < max_age_h * 3600:
            return old
        hdr = {**UA, "Accept": "application/json"}
        try:
            r = await client.get(f"{MSRC}/updates", headers=hdr, timeout=60)
            r.raise_for_status()
            docs = [d for d in r.json().get("value", []) if re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", d.get("ID", ""))]
            docs.sort(key=lambda d: d.get("InitialReleaseDate", ""), reverse=True)
            builds: dict[str, int] = {}
            vulns: dict[str, dict] = {}
            for d in docs[:months]:
                part = await self._msrc_doc(client, d, hdr)
                for v in part:
                    for major, (ubr, _) in v["fixes"].items():
                        builds[major] = max(builds.get(major, 0), ubr)
                    vulns.setdefault(v["id"], v)
            self.status["msrc"] = "ok"
            out = {"builds": builds, "vulns": list(vulns.values()), "_at": time.time()}
            cache.write_text(json.dumps(out))
            return out
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            log.warning("Microsoft security update feed failed: %s", e)
            self.status["msrc"] = "error"
            return old

    async def _msrc_doc(self, client: httpx.AsyncClient, d: dict, hdr: dict) -> list[dict]:
        """One month's CVRF, reduced to Windows build fixes; re-fetched only when Microsoft revises it."""
        cache = self.dir / f"msrc_{d['ID']}.json"
        try:
            old = json.loads(cache.read_text()) if cache.exists() else {}
        except ValueError:
            old = {}
        if old.get("rev") == d.get("CurrentReleaseDate"):
            return old["vulns"]
        r = await client.get(d.get("CvrfUrl") or f"{MSRC}/cvrf/{d['ID']}", headers=hdr, timeout=300)
        r.raise_for_status()
        out = parse_cvrf(r.json())
        cache.write_text(json.dumps({"rev": d.get("CurrentReleaseDate"), "vulns": out}))
        return out

    # --- Apple current releases (SOFA) -----------------------------------
    async def apple_latest(self, client: httpx.AsyncClient, max_age_h: float) -> dict[str, dict[str, str]]:
        """{'tvos': {'27': '27.3', '26': '26.6.1'}, 'ios': {...}, 'macos': {...}}, cached."""
        cache = self.dir / "apple_latest.json"
        try:
            old = json.loads(cache.read_text()) if cache.exists() else {}
        except ValueError:
            old = {}
        if old and time.time() - old.get("_at", 0) < max_age_h * 3600:
            return {k: v for k, v in old.items() if k != "_at"}
        out: dict = {}
        for osn, url in SOFA.items():
            try:
                r = await client.get(url, headers=UA, timeout=60)
                r.raise_for_status()
                vers = {}
                for o in r.json().get("OSVersions", []):
                    pv = (o.get("Latest") or {}).get("ProductVersion", "")
                    if pv:
                        vers[str(vtuple(pv)[0])] = pv
                out[osn] = vers
            except (httpx.HTTPError, ValueError, IndexError) as e:
                log.warning("Apple release feed %s failed: %s", osn, e)
                if old.get(osn):
                    out[osn] = old[osn]
        self.status["apple"] = "ok" if len(out) == len(SOFA) else "error"
        if out:
            cache.write_text(json.dumps({**out, "_at": time.time()}))
        return out

    # --- NVD -------------------------------------------------------------
    async def _nvd_get(self, client: httpx.AsyncClient, params: dict) -> dict:
        # Public rate limit: 5 requests / 30 s without a key, 50 with one.
        gap = 0.7 if self.nvd_key else 6.5
        wait = self._nvd_last + gap - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        headers = dict(UA)
        if self.nvd_key:
            headers["apiKey"] = self.nvd_key
        for attempt in range(3):
            self._nvd_last = time.monotonic()
            try:
                r = await client.get(NVD_URL, params=params, headers=headers, timeout=120)
                if r.status_code in (403, 429, 503):
                    await asyncio.sleep(30 * (attempt + 1))
                    continue
                r.raise_for_status()
                return r.json()
            except (httpx.HTTPError, ValueError) as e:
                log.warning("NVD request failed (%s): %s", params.get("virtualMatchString"), e)
                await asyncio.sleep(10)
        raise RuntimeError("NVD unavailable")

    @staticmethod
    def _slim(cve: dict, prefix: str) -> dict:
        """Keep only what the board needs: matches for this product, summary, severity, links."""
        matches = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if m.get("vulnerable") and m["criteria"].startswith(prefix + ":"):
                        matches.append({k: m[k] for k in m if k.startswith("version") or k == "criteria"})
        sev, score = nvd_severity(cve)
        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        refs = [r["url"] for r in cve.get("references", [])]
        return {"id": cve["id"], "m": matches, "sev": sev, "score": score,
                "sum": first_sentence(desc), "refs": refs[:6], "status": cve.get("vulnStatus", "")}

    async def nvd_product(self, client: httpx.AsyncClient, cpe_prefix: str, max_age_h: float) -> dict[str, dict]:
        """All CVEs NVD lists for a product (e.g. cpe:2.3:o:apple:macos), cached on disk.

        First run downloads everything; later runs fetch only CVEs changed since the last fetch."""
        key = re.sub(r"[^a-z0-9_]+", "_", cpe_prefix.lower())
        path = self.dir / f"nvd_{key}.json"
        cache = json.loads(path.read_text()) if path.exists() else {"fetched": None, "cves": {}}
        now = datetime.now(timezone.utc)
        fetched = datetime.fromisoformat(cache["fetched"]) if cache["fetched"] else None
        if fetched and now - fetched < timedelta(hours=max_age_h):
            self.status.setdefault("nvd", "ok")
            return cache["cves"]
        params = {"virtualMatchString": cpe_prefix, "resultsPerPage": 2000}
        if fetched and now - fetched < timedelta(days=110):
            params["lastModStartDate"] = (fetched - timedelta(hours=1)).isoformat(timespec="milliseconds")
            params["lastModEndDate"] = now.isoformat(timespec="milliseconds")
        else:
            cache["cves"] = {}
        start = 0
        try:
            while True:
                data = await self._nvd_get(client, {**params, "startIndex": start})
                for item in data.get("vulnerabilities", []):
                    c = self._slim(item["cve"], cpe_prefix)
                    cache["cves"][c["id"]] = c
                start += data.get("resultsPerPage", 0)
                if not data.get("resultsPerPage") or start >= data.get("totalResults", 0):
                    break
            cache["fetched"] = now.isoformat()
            path.write_text(json.dumps(cache))
            self.status["nvd"] = "ok"
        except RuntimeError:
            self.status["nvd"] = "cached" if cache["cves"] else "unavailable"
        return cache["cves"]

    def nvd_match(self, cves: dict[str, dict], version: str) -> list[dict]:
        out = []
        for c in cves.values():
            if c["status"] == "Rejected":
                continue
            hit, fix = False, ""
            for m in c["m"]:
                ok, fx = in_range(version, m)
                if ok:
                    hit = True
                    if fx and (not fix or vcmp(fx, fix) > 0):
                        fix = fx
            if hit:
                vendor = next((u for u in c["refs"] if "nvd.nist.gov" not in u and "cisa.gov" not in u), "")
                links = [["Full CVE record (NVD)", f"https://nvd.nist.gov/vuln/detail/{c['id']}"]]
                if vendor:
                    links.append(["Vendor advisory", vendor])
                out.append({"id": c["id"], "sev": c["sev"], "score": c["score"], "fixed": fix,
                            "sum": c["sum"], "links": links, "src": "NVD"})
        return out

    async def nvd_analyzed(self, client: httpx.AsyncClient, cve_id: str) -> bool:
        """Has NVD published affected-version data (configurations) for this CVE yet? Cached."""
        path = self.dir / "nvd_analyzed.json"
        cache = json.loads(path.read_text()) if path.exists() else {}
        hit = cache.get(cve_id)
        now = datetime.now(timezone.utc)
        if hit and (hit["cfg"] or now - datetime.fromisoformat(hit["at"]) < timedelta(hours=20)):
            return hit["cfg"]
        try:
            data = await self._nvd_get(client, {"cveId": cve_id})
            vulns = data.get("vulnerabilities", [])
            cfg = bool(vulns and vulns[0]["cve"].get("configurations"))
        except RuntimeError:
            return bool(hit and hit["cfg"])
        cache[cve_id] = {"cfg": cfg, "at": now.isoformat()}
        path.write_text(json.dumps(cache))
        return cfg
