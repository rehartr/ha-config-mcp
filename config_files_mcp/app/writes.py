"""Policy-checked file writes into a few allowed folders of /config.

Rules, all enforced here (not just in the tool descriptions):
  * only paths under the allowed folders (e.g. packages/, automations/, dashboards/),
  * only allowed file extensions (default .yaml / .yml),
  * never a path on the deny list, never through a symlink, never outside /config,
  * a new file is created only if it doesn't exist; replacing an existing file needs
    overwrite=true and the file's current sha256 (so an edit made since Claude last read
    it is never clobbered),
  * the content must parse as YAML (Home Assistant tags like !secret / !include allowed),
  * a copy of the old file is saved under the backup folder before it is replaced,
  * the write is atomic (temp file + rename), so HA never sees a half-written file.

Nothing in this module deletes or renames user files.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import yaml

from files import PolicyError, Sandbox

DEFAULT_WRITE_DIRS = ["packages", "automations", "dashboards"]
DEFAULT_WRITE_EXTENSIONS = [".yaml", ".yml"]
DEFAULT_BACKUP_DIR = ".config_files_mcp_backups"
MAX_WRITE_BYTES = 512 * 1024


class _HALoader(yaml.SafeLoader):
    """SafeLoader that accepts Home Assistant's custom tags (!secret, !include, !input ...)."""


def _any_tag(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_HALoader.add_multi_constructor("!", _any_tag)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Writer:
    def __init__(
        self,
        sandbox: Sandbox,
        write_dirs: list[str],
        extensions: list[str],
        backup_dir: str = DEFAULT_BACKUP_DIR,
    ):
        self.sb = sandbox
        self.write_dirs = [d.strip().strip("/").lower() for d in write_dirs if d and d.strip().strip("/")]
        self.extensions = [e.lower() if e.startswith(".") else "." + e.lower() for e in extensions if e]
        self.backup_rel = PurePosixPath(backup_dir.strip().strip("/") or DEFAULT_BACKUP_DIR)
        if ".." in self.backup_rel.parts:
            raise ValueError("backup_dir must stay inside /config")

    # ---------- policy ----------

    def _check_target(self, user_path: str) -> tuple[Path, PurePosixPath]:
        raw = (user_path or "").strip()
        for prefix in ("/config", "/homeassistant", str(self.sb.root)):
            if raw == prefix or raw.startswith(prefix + "/"):
                raw = raw[len(prefix):].lstrip("/")
                break
        if not raw or raw.startswith("/") or raw.startswith("~"):
            raise PolicyError("Give a file path relative to /config, e.g. 'packages/lights.yaml'.")
        rel = PurePosixPath(raw)
        if ".." in rel.parts or "." in rel.parts:
            raise PolicyError("'..' and '.' are not allowed in write paths.")
        if len(rel.parts) < 2 or rel.parts[0].lower() not in self.write_dirs:
            raise PolicyError(
                f"Writes are only allowed inside: {', '.join(d + '/' for d in self.write_dirs) or '(none)'}."
            )
        if rel.suffix.lower() not in self.extensions:
            raise PolicyError(f"Only {', '.join(self.extensions)} files can be written.")
        if self.sb.is_denied(rel):
            raise PolicyError(f"'{raw}' is blocked by the server's deny list.")
        if any(part.startswith(".") for part in rel.parts):
            raise PolicyError("Hidden files and folders can't be written.")
        # No symlinks anywhere along the way: every existing component must be a real dir/file.
        cur = self.sb.root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise PolicyError(f"'{raw}' goes through a symlink, which writes don't follow.")
        target = self.sb.root / rel
        real_parent = target.parent.resolve(strict=False)
        try:
            real_parent.relative_to(self.sb.root)
        except ValueError:
            raise PolicyError(f"'{raw}' points outside the config directory.") from None
        if target.exists() and not target.is_file():
            raise PolicyError(f"'{raw}' exists and is not a regular file.")
        return target, rel

    @staticmethod
    def _check_yaml(content: str) -> None:
        try:
            list(yaml.load_all(content, Loader=_HALoader))  # noqa: S506 - SafeLoader subclass
        except yaml.YAMLError as e:
            raise PolicyError(f"Not written: the content is not valid YAML ({e}).") from None

    # ---------- operations ----------

    def relative(self, user_path: str) -> str:
        """The path relative to /config, if writing there is allowed."""
        return self._check_target(user_path)[1].as_posix()

    def check(self, user_path: str, content: str, overwrite: bool, expected_sha256: str | None):
        """Every rule a write must pass, without writing. Returns (target, rel, data, old content or None)."""
        target, rel = self._check_target(user_path)
        data = content.encode("utf-8")
        if len(data) > MAX_WRITE_BYTES:
            raise PolicyError(f"Content is {len(data)} bytes, over the {MAX_WRITE_BYTES}-byte write limit.")
        self._check_yaml(content)
        if not target.exists():
            return target, rel, data, None
        old = target.read_bytes()
        current = sha256_bytes(old)
        if not overwrite:
            raise PolicyError(
                f"'{rel}' already exists. To replace it, call again with overwrite=true and "
                f"expected_sha256='{current}' (its current hash) after reviewing it."
            )
        if not expected_sha256 or expected_sha256.strip().lower() != current:
            raise PolicyError(
                f"'{rel}' has changed since it was read (sha256 is now {current}). "
                "Read it again before replacing it."
            )
        return target, rel, data, old

    def write(self, user_path: str, content: str, overwrite: bool, expected_sha256: str | None) -> dict:
        target, rel, data, old = self.check(user_path, content, overwrite, expected_sha256)
        existed = old is not None
        if existed and old == data:
            return {"path": rel.as_posix(), "status": "unchanged", "bytes": len(data), "sha256": sha256_bytes(old)}
        backup = self._backup(rel, old) if existed else None

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".cfmcp-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if existed:
                st = target.stat()
                os.chmod(tmp, st.st_mode & 0o7777)
            else:
                os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return {
            "path": rel.as_posix(),
            "status": "replaced" if existed else "created",
            "bytes": len(data),
            "sha256": sha256_bytes(data),
            "backup": backup,
            "next_step": "Run check_config, then the user reloads or restarts Home Assistant.",
        }

    def _backup(self, rel: PurePosixPath, old: bytes) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        brel = self.backup_rel / stamp / rel
        dest = self.sb.root / brel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(old)
        return brel.as_posix()

    def file_hash(self, user_path: str) -> dict:
        real, rel = self.sb.resolve(user_path)
        if not real.is_file():
            raise PolicyError(f"'{rel}' is not a regular file.")
        return {"path": rel.as_posix(), "sha256": sha256_bytes(real.read_bytes())}
