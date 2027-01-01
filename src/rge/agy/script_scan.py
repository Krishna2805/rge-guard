"""Safely read and analyse a local script file before execution.

Rejects UNC/device paths, ADS, reserved names, variable-built paths, and symlinks/junctions to remote targets;
reads regular UTF-8/UTF-16 files via a single open+fstat within per-file and per-call size/count limits.
Python files follow local imports under the same budget; scripts written earlier in the command are uninspected.
"""

from __future__ import annotations

import os
import re
import stat
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable

from rge.agy.inline_code import node_inline, python_inline

__all__ = ["Budget", "ScriptResult", "inspect", "lang_by_ext"]

MAX_FILE = 256 * 1024
# real entry points import ~33 local modules (~330 KB); smaller caps caused false prompts
MAX_TOTAL = 4 * 1024 * 1024
MAX_FILES = 64
MAX_LINK_HOPS = 8

_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {f"COM{i}" for i in range(1, 10)} | {
    f"LPT{i}" for i in range(1, 10)
}
_EXT_LANG = {
    ".py": "python", ".pyw": "python", ".js": "node", ".mjs": "node", ".cjs": "node",
    ".ps1": "ps", ".bat": "cmd", ".cmd": "cmd", ".sh": "sh", ".zsh": "sh",
}
_REPARSE_POINT = 0x400
_TAG_SYMLINK = 0xA000000C
_TAG_MOUNT_POINT = 0xA0000003
_DRIVE_REMOTE, _DRIVE_UNKNOWN, _DRIVE_NO_ROOT = 4, 0, 1

WasWritten = Callable[[str], bool]


@dataclass
class Budget:
    files: int = 0
    total: int = 0
    seen: set[str] = field(default_factory=set)  # per inspect() call
    missing: set[str] = field(default_factory=set)  # per tool call: candidates known not to exist


@dataclass(frozen=True)
class ScriptResult:
    status: str  # ok | missing | uninspected | skip
    reason: str = ""
    lang: str = ""
    path: str = ""
    text: str | None = None  # shell languages: the file text, for the shell classifier
    sink: bool = False
    strings: tuple[str, ...] = ()
    nested: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    findings: tuple = ()  # script_flow.Finding per unproven use of a zone value
    flowed: bool = False  # True when the proof-of-read analysis ran
    overflow: bool = False  # True when findings hit MAX_FINDINGS
    source: str = ""  # node: the file text


# Per-file proof-of-read callback set by caller: (path, source, has_sink) -> FlowResult.
FLOW: ContextVar[Callable[[str, str, bool], Any] | None] = ContextVar("rge_script_flow", default=None)


def lang_by_ext(name: str) -> str | None:
    n = name.strip().strip("\"'").lower()
    for ext, lang in _EXT_LANG.items():
        if n.endswith(ext):
            return lang
    return None


def raw_problem(p: str) -> str | None:
    s = p.replace("/", "\\")
    if s.startswith("\\\\"):
        return "UNC or device path"
    body = s[2:] if re.match(r"^[A-Za-z]:", s) else s
    if ":" in body:
        return "alternate data stream"
    for part in s.split("\\"):
        stem = part.split(".", 1)[0].strip().upper()
        if stem in _RESERVED:
            return "reserved device name"
    return None


def _drive_type(path: str) -> int:
    if os.name != "nt":
        return 3
    drive = os.path.splitdrive(path)[0]
    if not re.fullmatch(r"[A-Za-z]:", drive or ""):
        return _DRIVE_UNKNOWN
    import ctypes

    return int(ctypes.windll.kernel32.GetDriveTypeW(drive + "\\"))  # type: ignore[attr-defined]


def _link_target_problem(target: str) -> str | None:
    t = target.replace("/", "\\")
    if t.startswith("\\\\?\\") or t.startswith("\\??\\"):
        t = t[4:]
        if t.upper().startswith("UNC\\"):
            return "link to a network path"
    if t.startswith("\\\\"):
        return "link to a network path"
    if re.match(r"^[A-Za-z]:", t) and _drive_type(t) in (_DRIVE_REMOTE, _DRIVE_UNKNOWN):
        return "link to a remote drive"
    return None


def _check_links(path: str, hops: int = 0) -> tuple[str, str]:
    """('ok'|'missing'|'uninspected', reason). Walks every component with lstat; a link's target is checked without
    following it, and then walked the same way (chains of links)."""
    if hops > MAX_LINK_HOPS:
        return "uninspected", "too many links"
    dt = _drive_type(path)
    if dt == _DRIVE_NO_ROOT:
        return "missing", ""
    if dt in (_DRIVE_REMOTE, _DRIVE_UNKNOWN):
        return "uninspected", "not on a local drive"
    drive, rest = os.path.splitdrive(path)
    cur = drive + "\\"
    for part in [x for x in rest.replace("/", "\\").split("\\") if x]:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return "missing", ""
        except OSError as exc:
            return "uninspected", f"cannot stat ({exc.__class__.__name__})"
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _REPARSE_POINT and getattr(st, "st_reparse_tag", 0) in (_TAG_SYMLINK, _TAG_MOUNT_POINT):
            try:
                target = os.readlink(cur)
            except OSError:
                return "uninspected", "unreadable link"
            why = _link_target_problem(target)
            if why:
                return "uninspected", why
            t = target[4:] if target.startswith(("\\\\?\\", "\\??\\")) else target
            if not os.path.isabs(t):
                t = os.path.join(os.path.dirname(cur), t)
            status, why = _check_links(os.path.normpath(t), hops + 1)
            if status != "ok":
                return status, why
    return "ok", ""


def _read(path: str, budget: Budget) -> tuple[str, str | None, str]:
    """(status, text, reason): status ok | missing | uninspected."""
    if raw_problem(path):
        return "uninspected", None, raw_problem(path) or ""
    status, why = _check_links(path)
    if status != "ok":
        return status, None, why
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        return "missing", None, ""
    except OSError as exc:
        return "uninspected", None, f"cannot open ({exc.__class__.__name__})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "uninspected", None, "not a regular file"
        if st.st_size > MAX_FILE:
            return "uninspected", None, f"larger than {MAX_FILE // 1024} KiB"
        if budget.files + 1 > MAX_FILES or budget.total + st.st_size > MAX_TOTAL:
            return "uninspected", None, "inspection budget exhausted"
        chunks, left = [], st.st_size + 1
        while left > 0:
            b = os.read(fd, min(left, 65536))
            if not b:
                break
            chunks.append(b)
            left -= len(b)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE:
        return "uninspected", None, "file changed while reading"
    budget.files += 1
    budget.total += len(data)
    text = _decode(data)
    if text is None:
        return "uninspected", None, "not UTF-8 or UTF-16 with BOM"
    return "ok", text, ""


def _decode(data: bytes) -> str | None:
    try:
        if data.startswith(b"\xef\xbb\xbf"):
            return data[3:].decode("utf-8")
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16")
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _resolve(raw: str, base: str) -> str:
    p = os.path.expanduser(os.path.expandvars(raw))
    return os.path.normpath(os.path.join(base, p)) if base else os.path.normpath(p)


def _key(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def _module_candidates(mod: str, level: int, names: tuple[str, ...], cur: str, dirs: list[str]) -> list[list[str]]:
    """Per search root, the files that importing ``mod`` (and ``from mod import names``) would execute."""
    parts = [p for p in mod.split(".") if p]
    if level > 0:
        base = os.path.dirname(cur)
        for _ in range(level - 1):
            base = os.path.dirname(base)
        roots = [base]
    else:
        roots = dirs
    out: list[list[str]] = []
    for root in roots:
        chain: list[str] = []
        for i in range(1, len(parts)):
            chain.append(os.path.join(root, *parts[:i], "__init__.py"))
        if parts:
            chain.append(os.path.join(root, *parts) + ".py")
            chain.append(os.path.join(root, *parts, "__init__.py"))
        for n in names:
            if n != "*":
                chain.append(os.path.join(root, *parts, n) + ".py")
                chain.append(os.path.join(root, *parts, n, "__init__.py"))
        out.append(chain)
    return out


def _python(
    entry: str, text: str, budget: Budget, search_base: str, proc_cwd: str, was_written: WasWritten | None
) -> ScriptResult:
    sink, strings, nested, files = False, [], [], [entry]
    findings: list = []
    overflow = False
    flow = FLOW.get()
    dirs = [search_base]
    queue = [(entry, text)]
    done_imports: set[tuple[str, int, tuple[str, ...], str]] = set()
    while queue:
        cur, src = queue.pop(0)
        from rge.agy.script_flow import coding_problem

        enc = coding_problem("\n".join(src.split("\n", 2)[:2]).encode("utf-8", "replace"))  # PEP 263 lines 1-2
        if enc:  # CPython would decode this file differently from UTF-8
            return ScriptResult("uninspected", f"{os.path.basename(cur)}: {enc}", "python", entry)
        v = python_inline(src, full=True)
        if not v.parsed:
            return ScriptResult("uninspected", f"cannot parse {os.path.basename(cur)}", "python", entry)
        sink = sink or v.has_sink
        strings.extend(v.strings)
        nested.extend(v.nested_commands)
        path_dirs = list(v.path_dirs)
        if flow is not None:
            fr = flow(cur, src, v.has_sink)
            if fr.uninspected:
                return ScriptResult("uninspected", fr.uninspected, "python", entry)
            findings.extend(fr.findings)
            overflow = overflow or getattr(fr, "overflow", False)
            path_dirs.extend(d for d in fr.path_dirs if d not in path_dirs)  # computed sys.path
        for d, front in path_dirs:
            if raw_problem(d) is None:
                rd = _resolve(d, proc_cwd)  # relative sys.path entries resolve against the process cwd
                if rd not in dirs:
                    if front:
                        dirs.insert(0, rd)
                    else:
                        dirs.append(rd)
        for mod, level, names in v.imports:
            ikey = (mod, level, names, os.path.dirname(cur) if level else "")
            if ikey in done_imports:
                continue
            done_imports.add(ikey)
            for chain in _module_candidates(mod, level, names, cur, dirs):
                found = False
                for cand in chain:
                    k = _key(cand)
                    if raw_problem(cand):
                        continue
                    if was_written is not None and was_written(cand):
                        return ScriptResult("uninspected", f"{os.path.basename(cand)}: written earlier in this command",
                                            "python", entry)
                    if k in budget.missing:
                        continue
                    if k in budget.seen:
                        found = True
                        continue
                    status, t, why = _read(cand, budget)
                    if status == "missing":
                        budget.missing.add(k)
                        continue
                    if status != "ok":
                        return ScriptResult("uninspected", f"{os.path.basename(cand)}: {why}", "python", entry)
                    budget.seen.add(k)
                    queue.append((cand, t or ""))
                    files.append(cand)
                    found = True
                if found:
                    break  # the first search root that has the module wins, as on sys.path
    return ScriptResult(
        "ok", "", "python", entry, None, sink, tuple(strings), tuple(nested), tuple(files), tuple(findings),
        flow is not None, overflow,
    )


def _merge(a: ScriptResult, b: ScriptResult) -> ScriptResult:
    return ScriptResult("ok", "", "python", a.path, None, a.sink or b.sink, a.strings + b.strings, a.nested + b.nested,
                        a.files + b.files, a.findings + b.findings, a.flowed or b.flowed, a.overflow or b.overflow)


def inspect(raw: str, lang: str, base: str, budget: Budget, was_written: WasWritten | None = None,
            written_text: Callable[[str], str | None] | None = None) -> ScriptResult:
    """``lang``: python | pymod (``python -m``) | node | ps | cmd | sh. ``base``: the statement's absolute cwd."""
    budget.seen = set()
    p = raw.strip().replace('\\"', '"')
    if p[:1] in ('"', "'") and p[0] in p[1:]:
        p = p[1 : p.index(p[0], 1)]  # an operand token that swallowed an escaped quote: keep the quoted part
    p = p.strip().strip("\"'")
    if not p or "$" in p or "%" in os.path.expandvars(p):
        return ScriptResult("skip")  # built from variables: not inspected
    why = raw_problem(p)
    if why:
        return ScriptResult("uninspected", why, lang, p)
    if lang == "pymod":
        if not re.fullmatch(r"[A-Za-z_][\w.]*", p):
            return ScriptResult("skip")
        parts = p.split(".")
        cands = (os.path.join(base, *parts) + ".py", os.path.join(base, *parts, "__main__.py"))
        pkg_init = os.path.join(base, *parts, "__init__.py")
        if os.path.isfile(pkg_init) or (was_written is not None and was_written(pkg_init)) or \
                (was_written is not None and was_written(cands[1])):
            cands = (cands[1], cands[0])  # a regular package wins over a module of the same name
        for cand in cands:
            if was_written is not None and was_written(cand):
                # a script created by one literal creator is checked from that content
                created = written_text(cand) if written_text is not None else None
                if created is None:
                    return ScriptResult("uninspected", "written earlier in this command", "python", cand)
                status, text, why = "ok", created, ""
            else:
                status, text, why = _read(cand, budget)
            if status == "missing":
                continue
            if status != "ok":
                return ScriptResult("uninspected", why, "python", cand)
            budget.seen.add(_key(cand))
            # Search the module's own folder (scanning the whole project root adds ~640 ms per entry point);
            # relative imports still resolve.
            res = _python(cand, text or "", budget, os.path.dirname(cand), base, was_written)
            if res.status != "ok":
                return res
            # package __init__ files on the way run first (for `-m pkg` that is pkg/__init__.py itself)
            n_inits = len(parts) if cand.endswith("__main__.py") else len(parts) - 1
            pre = _python_inits(parts[:n_inits], base, budget, was_written)
            if pre is not None and pre.status != "ok":
                return pre
            return _merge(res, pre) if pre is not None else res
        # Not a local module (installed code is out of scope); reported as missing so that a module written earlier
        # in the same command is still caught by the adapter.
        return ScriptResult("missing", "", "python", cands[0])
    path = _resolve(p, base)
    why = raw_problem(path)
    if why:
        return ScriptResult("uninspected", why, lang, path)
    if was_written is not None and was_written(path):
        created = written_text(path) if written_text is not None else None
        if created is None:
            return ScriptResult("uninspected", "written earlier in this command", lang, path)
        status, text, why = "ok", created, ""
    else:
        status, text, why = _read(path, budget)
    if status != "ok":
        return ScriptResult(status, why, lang, path)
    budget.seen.add(_key(path))
    if lang == "python":
        return _python(path, text or "", budget, os.path.dirname(path), base, was_written)
    if lang == "node":
        v = node_inline(text or "", full=True)
        return ScriptResult("ok", "", "node", path, None, v.has_sink, v.strings, v.nested_commands, (path,), source=text or "")
    return ScriptResult("ok", "", lang, path, text or "", False, (), (), (path,))


def _python_inits(parts: list[str], base: str, budget: Budget, was_written: WasWritten | None) -> ScriptResult | None:
    acc: ScriptResult | None = None
    for i in range(1, len(parts) + 1):
        init = os.path.join(base, *parts[:i], "__init__.py")
        k = _key(init)
        if k in budget.seen or k in budget.missing:
            continue
        if was_written is not None and was_written(init):
            return ScriptResult("uninspected", "written earlier in this command", "python", init)
        status, text, why = _read(init, budget)
        if status == "missing":
            budget.missing.add(k)
            continue
        if status != "ok":
            return ScriptResult("uninspected", why, "python", init)
        budget.seen.add(k)
        r = _python(init, text or "", budget, os.path.dirname(init), base, was_written)
        if r.status != "ok":
            return r
        acc = r if acc is None else _merge(acc, r)
    return acc
