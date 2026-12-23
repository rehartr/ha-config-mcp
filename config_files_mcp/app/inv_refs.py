"""Where a device is used in the YAML under /config, and taking it out again.

plan() finds every use of a device's entities (or its device ID) and sorts them into
  * edits: uses that can be taken out without changing what the rest does (one light in a list,
    an action that only controls this device, one of several triggers, a scene or HomeKit entry),
  * manual: uses a person has to decide about (conditions, templates, the only trigger ...).
apply() writes the edits. Files are changed as text, so comments and layout stay as they are, and
every edited file is parsed again and compared with the intended result before it is accepted.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import yaml

from files import Sandbox

KINDS = ("automation", "script", "scene", "group", "homekit")  # what may be edited, and reloaded
ACTION_LISTS = ("sequence", "then", "else", "default", "parallel")
MAX_BYTES = 1024 * 1024


class CantEdit(Exception):
    pass


def files_in_use(root: Path, sandbox: Sandbox, skip: tuple[str, ...] = ()) -> list[str]:
    """The YAML files configuration.yaml pulls in, the dashboards, and shared templates."""
    try:
        main = (root / "configuration.yaml").read_text()
    except OSError:
        main = ""
    # comments don't include anything
    main = "\n".join(line for line in main.splitlines() if not line.lstrip().startswith("#"))
    paths = [root / "configuration.yaml", root / "dashboards", root / "custom_templates"]
    paths += [root / t.strip("'\"") for t in re.findall(r"!include(?:_dir_\w+)?\s+(\S+)", main)]
    paths += [root / t.strip("'\"") for t in re.findall(r"^\s+filename:\s*(\S+)", main, re.M)]
    out: list[str] = []
    for p in paths:
        for f in sorted(p.rglob("*")) if p.is_dir() else [p]:
            if f.suffix not in (".yaml", ".yml", ".jinja") or not f.is_file() or f.is_symlink():
                continue
            try:
                rel = PurePosixPath(f.resolve().relative_to(root.resolve()).as_posix())
            except ValueError:
                continue  # outside /config
            r = rel.as_posix()
            if r not in out and r not in skip and not sandbox.is_denied(rel) and not any(x.startswith(".") for x in rel.parts):
                out.append(r)
    return out


def finder(needles: list[str]) -> re.Pattern:
    alt = "|".join(re.escape(n) for n in sorted(set(needles), key=len, reverse=True))
    return re.compile(rf"(?<![\w.])(?:states\.)?({alt})(?!\w)", re.I)


class _File:
    """One YAML file: what goes, what stays, and the text without it."""

    def __init__(self, text: str, needles: list[str]):
        self.text = text
        self.needles = {n.lower() for n in needles}
        self.rx = finder(needles)
        self.root = yaml.compose(text, Loader=yaml.SafeLoader)
        self.gone: set[tuple[int, int]] = set()   # (list or mapping, position) taken out
        self.empty: set[int] = set()              # lists that become []
        self.text_for: dict[int, str] = {}        # scalars with a new value
        self.ops: list[tuple] = []
        self.edits: list[tuple[str, str, str]] = []
        self.manual: list[tuple[str, str, str]] = []
        self.item = ("", "")

    # ---- what each use means
    def need(self, why: str) -> None:
        row = (*self.item, why)
        if row not in self.manual:
            self.manual.append(row)

    def did(self, what: str) -> None:
        row = (*self.item, what)
        if row not in self.edits:
            self.edits.append(row)

    def has(self, node) -> bool:
        if isinstance(node, yaml.ScalarNode):
            return bool(self.rx.search(node.value))
        if isinstance(node, yaml.SequenceNode):
            return any(self.has(c) for c in node.value)
        return any(self.has(k) or self.has(v) for k, v in node.value)

    def ids(self, node) -> bool:
        """An entity_id / device_id value: True when nothing would be left of it."""
        if isinstance(node, yaml.SequenceNode):
            hit = [i for i, c in enumerate(node.value) if isinstance(c, yaml.ScalarNode) and c.value.strip().lower() in self.needles]
            if any(self.has(c) for i, c in enumerate(node.value) if i not in hit):
                self.need("a template names it")
            if hit and len(hit) == len(node.value):
                return True
            self.drop(node, hit)
            return False
        if not isinstance(node, yaml.ScalarNode):
            if self.has(node):
                self.need("it is named in a way this can't edit")
            return False
        parts = [p.strip() for p in node.value.split(",")]
        keep = [p for p in parts if p.lower() not in self.needles]
        if any(self.rx.search(p) for p in keep):
            self.need("a template names it")
        elif not keep:
            return True
        elif len(keep) < len(parts):
            self.text_for[id(node)] = ", ".join(keep)
            self.ops.append(("text", node, ", ".join(keep)))
            self.did("taken out of a list")
        return False

    def drop(self, node, positions: list[int]) -> None:
        if positions:
            self.gone |= {(id(node), i) for i in positions}
            self.ops.append(("drop", node, positions))
            self.did("taken out of a list" if isinstance(node, yaml.SequenceNode) else "entry taken out")

    @staticmethod
    def keys(node) -> dict:
        return {k.value: (i, v) for i, (k, v) in enumerate(node.value) if isinstance(k, yaml.ScalarNode)} \
            if isinstance(node, yaml.MappingNode) else {}

    def rest(self, node, done: tuple[str, ...], why: str) -> None:
        """Any other mention inside this mapping needs a person."""
        for k, v in node.value:
            if k.value not in done and (self.has(k) or self.has(v)):
                self.need("a template names it" if isinstance(v, yaml.ScalarNode) and v.value.strip().lower() not in self.needles else why)

    def trigger(self, node) -> bool:
        ks = self.keys(node)
        if not ks:
            if self.has(node):
                self.need("a trigger names it")
            return False
        dead = [k for k in ("entity_id", "device_id") if k in ks and self.ids(ks[k][1])]
        if dead:
            return True
        tgt = self.keys(ks["target"][1]) if "target" in ks else {}
        if tgt and self.target(ks["target"][1]):
            return True
        self.rest(node, ("entity_id", "device_id", "target"), "a trigger uses it")
        return False

    def target(self, node) -> bool:
        """A target: True when it would point at nothing."""
        ks = self.keys(node)
        if not ks:
            if self.has(node):
                self.need("a template names it")
            return False
        dead = [ks[k][0] for k in ("entity_id", "device_id") if k in ks and self.ids(ks[k][1])]
        if dead and len(dead) == len(ks):
            return True
        self.drop(node, dead)
        return False

    def triggers(self, node) -> bool:
        rows = node.value if isinstance(node, yaml.SequenceNode) else [node]
        hit = [i for i, t in enumerate(rows) if self.trigger(t)]
        if hit and len(hit) == len(rows):
            return True
        if hit:
            self.gone |= {(id(node), i) for i in hit}
            self.ops.append(("drop", node, hit))
            self.did("trigger taken out")
        return False

    def step(self, node) -> bool:
        """One action: True when it exists only for this device."""
        ks = self.keys(node)
        if not ks:
            if self.has(node):
                self.need("a template names it")
            return False
        if "condition" in ks or "conditions" in ks and "sequence" not in ks:
            if self.has(node):
                self.need("a condition depends on it")
            return False
        if "action" in ks or "service" in ks:
            done, dead = ["target", "entity_id"], False
            if "target" in ks:
                dead = self.target(ks["target"][1])
            if "entity_id" in ks:
                dead = self.ids(ks["entity_id"][1]) or dead
            if "data" in ks and (dk := self.keys(ks["data"][1])):
                if "entity_id" in dk:
                    dead = self.ids(dk["entity_id"][1]) or dead
                if not dead:
                    self.rest(ks["data"][1], ("entity_id",), "an action's settings name it")
                done.append("data")
            if not dead:
                self.rest(node, tuple(done), "an action's settings name it")
            return dead
        if "device_id" in ks and ("type" in ks or "domain" in ks) or "scene" in ks:
            return self.ids(ks["device_id" if "device_id" in ks else "scene"][1])
        done = []
        for k in ACTION_LISTS:
            if k in ks:
                done.append(k)
                self.steps(ks[k][1], k)
        if "choose" in ks:
            done.append("choose")
            opts = ks["choose"][1]
            for o in opts.value if isinstance(opts, yaml.SequenceNode) else [opts]:
                ok = self.keys(o)
                if "sequence" in ok:
                    self.steps(ok["sequence"][1], "sequence")
                if ok:
                    self.rest(o, ("sequence",), "a condition depends on it")
        if "repeat" in ks:
            done.append("repeat")
            rk = self.keys(ks["repeat"][1])
            if "sequence" in rk:
                self.steps(rk["sequence"][1], "sequence")
            if "for_each" in rk and self.ids(rk["for_each"][1]):
                self.need("a repeat runs only for it")
            if rk:
                self.rest(ks["repeat"][1], ("sequence", "for_each"), "a repeat depends on it")
        if "wait_for_trigger" in ks:
            done.append("wait_for_trigger")
            if self.triggers(ks["wait_for_trigger"][1]):
                self.need("a step waits only for it")
        self.rest(node, tuple(done), "a condition depends on it" if "if" in ks else "a step depends on it")
        return False

    def steps(self, node, name: str, top: bool = False) -> bool:
        rows = node.value if isinstance(node, yaml.SequenceNode) else [node]
        hit = [i for i, s in enumerate(rows) if self.step(s)]
        if not hit:
            return False
        if len(hit) == len(rows):
            if top:
                return True
            if not isinstance(node, yaml.SequenceNode):
                self.need("a step is only for it")
                return False
            self.empty.add(id(node))  # the branch stays, with nothing to do, so the others still work the same
            self.ops.append(("empty", node, None))
        else:
            self.gone |= {(id(node), i) for i in hit}
            self.ops.append(("drop", node, hit))
        self.did("action taken out")
        return False

    def automation(self, node, key: str = "") -> None:
        ks = self.keys(node)
        self.item = ("automation", ks["alias"][1].value if "alias" in ks else ks["id"][1].value if "id" in ks else "Unnamed")
        done = []
        for k in ("triggers", "trigger"):
            if k in ks:
                done.append(k)
                if self.triggers(ks[k][1]):
                    self.need("nothing else starts it, so it will never run")
        for k in ("actions", "action"):
            if k in ks:
                done.append(k)
                if self.steps(ks[k][1], k, True):
                    self.need("it has nothing else to do")
        self.rest(node, (*done, "alias", "description", "id"), "a condition depends on it"
                  if any(k in ks and self.has(ks[k][1]) for k in ("condition", "conditions")) else "its settings name it")

    def script(self, node, key: str) -> None:
        ks = self.keys(node)
        self.item = ("script", ks["alias"][1].value if "alias" in ks else key)
        if "sequence" in ks and self.steps(ks["sequence"][1], "sequence", True):
            self.need("it has nothing else to do")
        if ks:
            self.rest(node, ("sequence", "alias", "description"), "its settings name it")

    def scene(self, node, key: str = "") -> None:
        ks = self.keys(node)
        self.item = ("scene", ks["name"][1].value if "name" in ks else "Unnamed")
        if "entities" in ks:
            if self.entries(ks["entities"][1]):
                self.need("it has nothing else in it")
            elif "metadata" in ks and self.entries(ks["metadata"][1]):
                self.need("its settings name it")
        self.rest(node, ("entities", "metadata", "name"), "its settings name it")

    def entries(self, node) -> bool:
        """A mapping (or list) keyed by entity ID: True when nothing would be left."""
        if isinstance(node, yaml.SequenceNode):
            return self.ids(node)
        rows = node.value if isinstance(node, yaml.MappingNode) else []
        hit = [i for i, (k, _) in enumerate(rows) if k.value.strip().lower() in self.needles]
        if any(self.has(v) for i, (_, v) in enumerate(rows) if i not in hit):
            self.need("its settings name it")
        if hit and len(hit) == len(rows):
            return True
        self.drop(node, hit)
        return False

    def group(self, node, key: str) -> None:
        ks = self.keys(node)
        self.item = ("group", ks["name"][1].value if "name" in ks else key)
        if "entities" in ks and self.ids(ks["entities"][1]):
            self.need("it has nothing else in it")
        if ks:
            self.rest(node, ("entities", "name"), "its settings name it")

    def homekit(self, node, key: str = "") -> None:
        ks = self.keys(node)
        self.item = ("homekit", ks["name"][1].value if "name" in ks else "HomeKit bridge")
        if "filter" in ks:
            fk = self.keys(ks["filter"][1])
            for k in ("include_entities", "exclude_entities"):
                if k in fk and self.ids(fk[k][1]):
                    self.need("the bridge shares nothing else")
            if fk:
                self.rest(ks["filter"][1], ("include_entities", "exclude_entities"), "its settings name it")
        if "entity_config" in ks and self.entries(ks["entity_config"][1]):
            self.drop(node, [ks["entity_config"][0]])
        self.rest(node, ("filter", "entity_config", "name"), "its settings name it")

    def section(self, kind: str, node) -> None:
        fn = getattr(self, kind)
        if isinstance(node, yaml.SequenceNode):
            for c in node.value:
                if self.has(c):
                    fn(c, "") if isinstance(c, yaml.MappingNode) else self.need("it is named here")
        elif kind in ("script", "group"):
            for k, v in getattr(node, "value", []):
                if self.has(v):
                    fn(v, k.value)
        elif isinstance(node, yaml.MappingNode):
            fn(node, "")

    def guess(self) -> str:
        """What a file without section names holds (it is included under one)."""
        n = self.root
        if isinstance(n, yaml.SequenceNode):
            ks = [set(self.keys(c)) for c in n.value]
            if ks and all(k & {"action", "actions", "use_blueprint"} for k in ks):
                return "automation"
            if ks and all("entities" in k and "name" in k for k in ks):
                return "scene"
        elif isinstance(n, yaml.MappingNode) and n.value and all("sequence" in self.keys(v) or "use_blueprint" in self.keys(v) for _, v in n.value):
            return "script"
        return ""

    def scan(self) -> None:
        kind = self.guess()
        if kind:
            return self.section(kind, self.root)
        for k, v in self.root.value if isinstance(self.root, yaml.MappingNode) else []:
            name = str(k.value).split(" ")[0]
            if name in KINDS:
                self.section(name, v)
            elif self.has(v):
                self.item = (name, "")
                self.need(f"the {name} section names it")
        if isinstance(self.root, yaml.SequenceNode) and self.has(self.root):
            self.need("it is named here")

    # ---- the text without it
    def last(self, node) -> int:
        """The last line that belongs to a node (block ends are reported at the next token)."""
        if isinstance(node, yaml.ScalarNode):
            e = node.end_mark
            if node.style in ("|", ">"):
                n = e.line - 1 if e.column == 0 else e.line
                while n > node.start_mark.line and not self.lines[n].strip():
                    n -= 1
                return n
            return e.line
        if node.flow_style or not node.value:
            return node.end_mark.line
        v = node.value[-1]
        return max(self.last(v[0]), self.last(v[1])) if isinstance(node, yaml.MappingNode) else self.last(v)

    def result(self) -> str:
        self.lines = self.text.splitlines(keepends=True)
        starts = [0]
        for ln in self.lines:
            starts.append(starts[-1] + len(ln))
        cut: list[tuple[int, int, str]] = []

        def begin(n) -> int:  # the value itself, after an "&anchor"
            m = re.compile(r"&\S+\s+").match(self.text, n.start_mark.index)
            return m.end() if m else n.start_mark.index

        def src(n) -> str:
            return self.text[n.start_mark.index:n.end_mark.index]
        seen = set()
        for op, node, arg in self.ops:
            if (op, id(node), str(arg)) in seen:
                continue  # an anchored block, met again through its alias
            seen.add((op, id(node), str(arg)))
            if op == "text":
                q = node.style if node.style in ("'", '"') else ""
                if node.style in ("|", ">"):
                    raise CantEdit
                cut.append((begin(node), node.end_mark.index, q + arg + q))
            elif op == "empty" or node.flow_style:
                if node.flow_style:
                    keep = [] if op == "empty" else [r for i, r in enumerate(node.value) if i not in arg]
                    seq = isinstance(node, yaml.SequenceNode)
                    if any((id(r) in self.text_for) for r in keep if seq):
                        raise CantEdit
                    body = ", ".join(src(r) if seq else f"{src(r[0])}: {src(r[1])}" for r in keep)
                    cut.append((begin(node), node.end_mark.index, f"[{body}]" if seq else f"{{{body}}}"))
                else:  # "sequence:" followed by a block list becomes "sequence: []"
                    a = node.start_mark
                    head = self.text[:starts[a.line]]
                    if self.text[starts[a.line]:a.index].strip():
                        raise CantEdit
                    colon = len(head)
                    while True:  # back over comments and blank lines to the key's own line
                        prev = head.rstrip("\n").rfind("\n", 0, colon - 1) + 1
                        line = head[prev:colon]
                        if line.strip() and not line.lstrip().startswith("#"):
                            break
                        if prev == 0:
                            raise CantEdit
                        colon = prev
                    m = re.match(r"\s*(?:- )*[\w-]+:", line)
                    if not m or line[m.end():].strip() and not line[m.end():].lstrip().startswith("#"):
                        raise CantEdit
                    cut.append((prev + m.end(), prev + m.end(), " []"))
                    cut.append((starts[a.line], starts[self.last(node) + 1], ""))
            else:
                for i in arg:
                    r = node.value[i]
                    pair = isinstance(node, yaml.MappingNode)
                    a = (r[0] if pair else r).start_mark
                    lead = self.lines[a.line][:a.column]
                    if not re.fullmatch(r"\s*" if pair else r"\s*-\s+", lead):
                        raise CantEdit
                    cut.append((starts[a.line], starts[max(self.last(x) for x in (r if pair else (r,))) + 1], ""))
        cut.sort(key=lambda c: (c[0], -c[1]))
        out, at = [], 0
        for a, b, new in cut:
            if a < at:
                if b <= at:
                    continue  # inside something that goes anyway
                raise CantEdit
            out += [self.text[at:a], new]
            at = b
        text = "".join(out) + self.text[at:]
        if self.plain(yaml.compose(text, Loader=yaml.SafeLoader)) != self.plain(self.root, True):
            raise CantEdit
        return text

    def plain(self, n, planned: bool = False):
        if isinstance(n, yaml.ScalarNode):
            return self.text_for.get(id(n), n.value) if planned else n.value
        if n is None or planned and id(n) in self.empty:
            return (getattr(n, "tag", ""),)
        keep = [r for i, r in enumerate(n.value) if not planned or (id(n), i) not in self.gone]
        return (n.tag, *((self.plain(r, planned) for r in keep) if isinstance(n, yaml.SequenceNode) else
                         ((self.plain(k, planned), self.plain(v, planned)) for k, v in keep)))


def stamp(text: str, note: str) -> str:
    """A dated line in the file's heading comment, or a new first line."""
    lines = text.splitlines(keepends=True)
    head = 0
    while head < len(lines) and lines[head].startswith("#"):
        head += 1
    at = next((i for i in range(1, head) if re.match(r"#\s*[=-]{8,}\s*$", lines[i])), 0)  # the heading's closing rule
    if at and re.match(r"#\s*[=-]{8,}\s*$", lines[0]):
        lines.insert(at, note)
    else:
        lines.insert(0, note)
    return "".join(lines)


def plan(root: Path, sandbox: Sandbox, needles: list[str], skip: tuple[str, ...] = (), can_write: bool = True) -> dict:
    """{"edits": [[kind, name, what, file]], "manual": [...], "files": {file: (old sha256, new text)}}"""
    out: dict = {"edits": [], "manual": [], "files": {}, "kinds": set()}
    if not needles:
        return out
    rx = finder(needles)
    for rel in files_in_use(root, sandbox, skip):
        p = root / rel
        raw = p.read_bytes()
        text = raw.decode("utf-8", "replace")
        if not rx.search(text):
            continue
        page = rel.startswith("dashboards/")
        if page or rel.endswith(".jinja") or len(raw) > MAX_BYTES or b"\r" in raw:
            body = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
            if rx.search(body):
                out["manual"].append(["dashboard" if page else "template" if rel.endswith(".jinja") else "file", "",
                                      "a dashboard shows it" if page else "it is named here", rel])
            continue
        try:
            f = _File(text, needles)
            f.scan()
        except yaml.YAMLError:
            out["manual"].append(["file", "", "it is named here, and the file couldn't be read as YAML", rel])
            continue
        if f.edits:
            try:
                if not can_write:
                    raise CantEdit
                out["files"][rel] = (hashlib.sha256(raw).hexdigest(), f.result())
                out["edits"] += [[*e, rel] for e in f.edits]
                out["kinds"] |= {e[0] for e in f.edits}
            except (CantEdit, yaml.YAMLError):
                f.manual += [(k, n, "it can't be taken out automatically here") for k, n in dict.fromkeys(e[:2] for e in f.edits)]
        out["manual"] += [[*m, rel] for m in f.manual]
    return out


def _replace(p: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".cfmcp-", dir=p.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, p.stat().st_mode & 0o7777)
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def apply(root: Path, files: dict[str, tuple[str, str]], backup_dir: str, note: str) -> dict[str, bytes]:
    """Back up and write the planned files. Returns the old contents, for undo()."""
    old = {rel: (root / rel).read_bytes() for rel in files}
    if any(hashlib.sha256(old[rel]).hexdigest() != sha for rel, (sha, _) in files.items()):
        raise RuntimeError("a file changed in the meantime")
    at = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for rel, data in old.items():
        b = root / backup_dir / at / rel
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(data)
    try:
        for rel, (_, text) in files.items():
            _replace(root / rel, stamp(text, note).encode())
    except BaseException:
        undo(root, old)
        raise
    return old


def undo(root: Path, old: dict[str, bytes]) -> None:
    for rel, data in old.items():
        _replace(root / rel, data)
