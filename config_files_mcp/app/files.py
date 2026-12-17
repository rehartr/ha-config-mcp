"""Read-only, policy-checked access to a directory tree.

Every path a client sends goes through `Sandbox.resolve`, which:
  * rejects absolute paths and anything that escapes the root (including via symlinks),
  * rejects paths that match the deny list (checked on the path as given AND on the
    resolved target, so a symlink can't be used to reach a denied file).

Nothing in this module opens a file for writing (writes live in writes.py).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

DEFAULT_DENY_PATTERNS = [
    "secrets.yaml",
    ".storage",
    ".cloud",
    ".ssh",
    ".git",
    ".env",
    "*.db",
    "*.db-shm",
    "*.db-wal",
    "*.sqlite*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
]


class PolicyError(Exception):
    """Raised when a request is refused. The message is safe to show to the client."""


@dataclass
class Entry:
    path: str
    type: str
    size: int
    modified: str

    def as_dict(self) -> dict:
        return {"path": self.path, "type": self.type, "size": self.size, "modified": self.modified}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _type_of(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    return "other"


class Sandbox:
    def __init__(self, root: str | os.PathLike, deny_patterns: list[str], max_file_bytes: int):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError(f"root {self.root} is not a directory")
        # Matching is case-insensitive so "Secrets.yaml" can't slip past "secrets.yaml".
        self.deny_patterns = [p.strip().strip("/").lower() for p in deny_patterns if p and p.strip().strip("/")]
        self.max_file_bytes = max_file_bytes

    # ---------- policy ----------

    def is_denied(self, rel: PurePosixPath) -> bool:
        parts = tuple(part.lower() for part in rel.parts)
        for pat in self.deny_patterns:
            if "/" in pat:
                # Anchored pattern: match the path itself or any parent of it.
                for i in range(1, len(parts) + 1):
                    if fnmatch.fnmatchcase("/".join(parts[:i]), pat):
                        return True
            else:
                # Bare pattern: match any single path component.
                if any(fnmatch.fnmatchcase(part, pat) for part in parts):
                    return True
        return False

    def _rel(self, p: Path) -> PurePosixPath:
        return PurePosixPath(p.relative_to(self.root).as_posix())

    def resolve(self, user_path: str | None) -> tuple[Path, PurePosixPath]:
        """Turn a client-supplied path into (absolute real path, path relative to root)."""
        raw = (user_path or ".").strip()
        # Accept "/config/foo" or "/homeassistant/foo" as a convenience, since that's how
        # people refer to files in HA. Anything else absolute is refused.
        for prefix in ("/config", "/homeassistant", str(self.root)):
            if raw == prefix or raw.startswith(prefix + "/"):
                raw = raw[len(prefix):].lstrip("/") or "."
                break
        if raw.startswith("/") or raw.startswith("~"):
            raise PolicyError("Use a path relative to the config directory, e.g. 'automations.yaml'.")
        given = PurePosixPath(raw)
        if ".." in given.parts:
            raise PolicyError("'..' is not allowed in paths.")
        if self.is_denied(given):
            raise PolicyError(f"'{raw}' is blocked by the server's deny list.")
        real = (self.root / given).resolve(strict=False)
        try:
            rel = self._rel(real)
        except ValueError:
            raise PolicyError(f"'{raw}' points outside the config directory.") from None
        if self.is_denied(rel):
            raise PolicyError(f"'{raw}' is blocked by the server's deny list.")
        if not real.exists():
            raise PolicyError(f"'{raw}' does not exist.")
        return real, (rel if rel.parts else PurePosixPath("."))

    # ---------- operations ----------

    def info(self, user_path: str) -> dict:
        real, rel = self.resolve(user_path)
        st = real.stat()
        d = Entry(rel.as_posix(), _type_of(st.st_mode), st.st_size, _iso(st.st_mtime)).as_dict()
        if d["type"] == "file":
            d["readable_as_text"] = st.st_size <= self.max_file_bytes and not self._looks_binary(real)
        return d

    def list_dir(self, user_path: str, recursive: bool, max_entries: int) -> dict:
        real, rel = self.resolve(user_path)
        if not real.is_dir():
            raise PolicyError(f"'{rel}' is a file, not a directory.")
        entries: list[dict] = []
        hidden = 0
        truncated = False
        stack = [real]
        while stack:
            cur = stack.pop()
            try:
                children = sorted(os.scandir(cur), key=lambda e: e.name)
            except OSError:
                continue
            subdirs = []
            for de in children:
                try:
                    child_rel = self._rel(Path(de.path))
                except ValueError:
                    continue
                if self.is_denied(child_rel):
                    hidden += 1
                    continue
                # Don't follow symlinks out of the tree or into denied places.
                if de.is_symlink():
                    try:
                        target_rel = self._rel(Path(de.path).resolve())
                    except (ValueError, OSError):
                        hidden += 1
                        continue
                    if self.is_denied(target_rel):
                        hidden += 1
                        continue
                try:
                    st = de.stat()
                except OSError:
                    continue
                if len(entries) >= max_entries:
                    truncated = True
                    break
                t = _type_of(st.st_mode)
                entries.append(Entry(child_rel.as_posix(), t, st.st_size, _iso(st.st_mtime)).as_dict())
                if recursive and t == "dir" and not de.is_symlink():
                    subdirs.append(Path(de.path))
            if truncated:
                break
            stack.extend(reversed(subdirs))
        return {
            "directory": rel.as_posix(),
            "entries": entries,
            "hidden_by_policy": hidden,
            "truncated": truncated,
        }

    @staticmethod
    def _looks_binary(p: Path) -> bool:
        try:
            with p.open("rb") as f:
                chunk = f.read(8192)
        except OSError:
            return True
        return b"\x00" in chunk

    def read(self, user_path: str, start_line: int, max_lines: int) -> dict:
        real, rel = self.resolve(user_path)
        if not real.is_file():
            raise PolicyError(f"'{rel}' is not a regular file.")
        size = real.stat().st_size
        if size > self.max_file_bytes:
            raise PolicyError(
                f"'{rel}' is {size} bytes, over the {self.max_file_bytes}-byte limit. "
                "Use search_files to find the part you need."
            )
        if self._looks_binary(real):
            raise PolicyError(f"'{rel}' looks like a binary file.")
        raw_bytes = real.read_bytes()
        text = raw_bytes.decode("utf-8", errors="replace")
        lines = text.splitlines()
        start = max(1, start_line)
        end = min(len(lines), start - 1 + max_lines)
        body = "\n".join(f"{i:>5}  {lines[i - 1]}" for i in range(start, end + 1))
        return {
            "path": rel.as_posix(),
            "total_lines": len(lines),
            "start_line": start,
            "end_line": end,
            "more": end < len(lines),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "content": body,
        }

    def search(
        self,
        query: str,
        user_path: str,
        glob: str,
        regex: bool,
        case_sensitive: bool,
        max_results: int,
    ) -> dict:
        if not query:
            raise PolicyError("query must not be empty.")
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(query if regex else re.escape(query), flags)
        except re.error as e:
            raise PolicyError(f"Invalid regular expression: {e}") from None
        listing = self.list_dir(user_path, recursive=True, max_entries=50_000)
        matches: list[dict] = []
        files_searched = 0
        truncated = False
        for e in listing["entries"]:
            if e["type"] != "file" or e["size"] > self.max_file_bytes:
                continue
            name = PurePosixPath(e["path"]).name
            if glob and not (fnmatch.fnmatch(name, glob) or fnmatch.fnmatch(e["path"], glob)):
                continue
            p = self.root / e["path"]
            if self._looks_binary(p):
                continue
            files_searched += 1
            try:
                with p.open("r", encoding="utf-8", errors="replace") as f:
                    for n, line in enumerate(f, 1):
                        if pattern.search(line):
                            matches.append({"path": e["path"], "line": n, "text": line.rstrip("\n")[:500]})
                            if len(matches) >= max_results:
                                truncated = True
                                break
            except OSError:
                continue
            if truncated:
                break
        return {
            "matches": matches,
            "files_searched": files_searched,
            "truncated": truncated or listing["truncated"],
        }
