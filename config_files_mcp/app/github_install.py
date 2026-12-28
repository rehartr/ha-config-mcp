"""Install YAML files from the owner's GitHub repositories into /config.

Claude passes a short-lived download link per file, so the app stores no GitHub login.
Every limit of write_file still applies (see writes.py). On top of that:
  * links must be https://raw.githubusercontent.com/<allowed owner>/..., no redirects,
  * the file's place in the repository must be config/<path>, the same path it is written to,
  * the download must match the sha256 given in the call,
  * all files are downloaded and checked before the first one is written.
Links carry a temporary token, so they never appear in results, errors or logs.
"""

from __future__ import annotations

import logging
from urllib.parse import unquote, urlsplit

import httpx

from files import PolicyError
from writes import MAX_WRITE_BYTES, Writer, sha256_bytes

HOST = "raw.githubusercontent.com"
MAX_FILES = 25

# httpx logs every full URL at INFO, which would put the links' tokens in the app log.
logging.getLogger("httpx").setLevel(logging.WARNING)


def check_url(url: str, path: str, owner: str) -> str:
    """Return a printable source (no token) or raise PolicyError."""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise PolicyError(f"'{path}': the link is not a valid URL.") from None
    if u.scheme != "https" or u.hostname != HOST or port or u.username or u.password:
        raise PolicyError(f"'{path}': only https://{HOST} links are allowed.")
    parts = [unquote(p) for p in u.path.split("/")[1:]]
    if any(p in ("", ".", "..") or "/" in p or "\\" in p for p in parts):
        raise PolicyError(f"'{path}': the link has an unusual path.")
    if not owner or parts[0].lower() != owner.lower():
        raise PolicyError(f"'{path}': the link is not in {owner or 'an allowed'} account's repositories.")
    want = ["config", *path.split("/")]
    # owner / repo / ref (one or more parts) / config / <path>
    if len(parts) < 3 + len(want) or parts[-len(want):] != want:
        raise PolicyError(f"'{path}': the link must point to config/{path} in the repository.")
    return "/".join(parts)


async def download(client: httpx.AsyncClient, url: str, path: str) -> bytes:
    data = bytearray()
    try:
        async with client.stream("GET", url) as r:
            if r.status_code != 200:
                raise PolicyError(f"'{path}': GitHub answered {r.status_code} (the link may have expired).")
            async for chunk in r.aiter_bytes():
                data += chunk
                if len(data) > MAX_WRITE_BYTES:
                    raise PolicyError(f"'{path}': over the {MAX_WRITE_BYTES}-byte write limit.")
    except httpx.HTTPError as e:
        raise PolicyError(f"'{path}': download failed ({type(e).__name__}).") from None
    return bytes(data)


async def install(writer: Writer, owner: str, files: list[dict], transport=None) -> dict:
    if not files or len(files) > MAX_FILES:
        raise PolicyError(f"Give 1 to {MAX_FILES} files.")
    seen, ready = set(), []
    for f in files:
        rel = writer.relative(f["path"])
        if rel.lower() in seen:
            raise PolicyError(f"'{rel}' is listed twice.")
        seen.add(rel.lower())
        ready.append((f, rel, check_url(f["url"], rel, owner)))

    checked = []
    async with httpx.AsyncClient(timeout=30, follow_redirects=False, transport=transport) as client:
        for f, rel, source in ready:
            data = await download(client, f["url"], rel)
            if sha256_bytes(data) != f["sha256"].strip().lower():
                raise PolicyError(f"'{rel}': the download does not match the given sha256. Nothing was written.")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                raise PolicyError(f"'{rel}' is not UTF-8 text.") from None
            replaces = f.get("replaces_sha256") or None
            writer.check(rel, text, bool(replaces), replaces)
            checked.append((rel, text, replaces, source))

    results = []
    for rel, text, replaces, source in checked:
        try:
            results.append({**writer.write(rel, text, bool(replaces), replaces), "source": source})
        except (PolicyError, OSError) as e:
            return {"error": f"Stopped at '{rel}': {e}", "written_before_stop": results}
    return {"files": results, "next_step": "Run check_config, then the user reloads or restarts Home Assistant."}
