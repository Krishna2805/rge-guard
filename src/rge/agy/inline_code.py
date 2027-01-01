"""Write detection for inline interpreter code (``python -c``, ``node -e``, here-strings piped to an interpreter).

Decides whether inline code has a *write sink*; without one, mentioned paths are treated as reads.
Python code is parsed with ``ast`` (falling back to regex markers on syntax errors); Node uses regex markers only.
Literal process calls (``subprocess.run(['rm', 'docs/a.md'])``, ``os.system('del x')``) are returned as nested
commands for the shell classifier rather than counted as sinks directly.

Limits: dynamically built names (``getattr(os, 'rem' + 'ove')``), imported modules that write, and runtime types
(``io.StringIO().write`` counts as a sink, which only over-blocks).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

__all__ = ["InlineVerdict", "python_inline", "node_inline"]


@dataclass(frozen=True)
class InlineVerdict:
    has_sink: bool
    nested_commands: tuple[str, ...] = field(default_factory=tuple)
    strings: tuple[str, ...] = field(default_factory=tuple)  # string literals, reported when there is a sink
    # Full-file mode only (script files):
    parsed: bool = True
    imports: tuple[tuple[str, int, tuple[str, ...]], ...] = field(default_factory=tuple)  # (module, level, names)
    path_dirs: tuple[tuple[str, bool], ...] = field(default_factory=tuple)  # (literal sys.path dir, inserted in front)


_OPEN_LIKE = frozenset({
    "open", "fdopen", "File", "Dataset", "ZipFile", "GzipFile", "BZ2File", "LZMAFile", "TarFile",
})
_OPEN_MODULE_FUNCS = frozenset({"tarfile.open", "gzip.open", "bz2.open", "lzma.open", "io.open", "codecs.open"})
_SINK_NAMES = frozenset({
    "write_text", "write_bytes", "writelines", "write_csv", "write_parquet", "write_table", "write_html",
    "write_image", "write_json", "write_ipc", "write_dataset", "save", "savez", "savez_compressed", "save_npz",
    "savetxt", "savefig", "imsave", "imwrite", "save_pretrained", "save_model", "extractall",
    "writestr", "urlretrieve", "symlink", "symlink_to", "hardlink_to", "unlink", "removedirs",
    "rmdir", "rmtree", "mkdir", "makedirs", "touch", "renames", "truncate", "chmod", "chown",
    "copy2", "copyfile", "copytree", "copymode", "copystat", "make_archive", "unpack_archive",
    "FileHandler", "RotatingFileHandler", "TimedRotatingFileHandler",
})
# Names that are also common list, dict or pandas methods: sinks only in their file-system forms.
_FS_ONLY = {
    "copy": ("shutil.",),
    "move": ("shutil.",),
    "remove": ("os.", "os.path.", "pathlib."),
    "link": ("os.",),
}
_TO_WRITERS = frozenset({
    "to_csv", "to_excel", "to_json", "to_parquet", "to_pickle", "to_feather", "to_hdf", "to_sql", "to_stata",
    "to_html", "to_latex", "to_markdown",
})
_TO_PATH_KWARGS = frozenset({"path_or_buf", "path", "buf", "excel_writer", "name", "con"})
_PROCESS_FUNCS = frozenset({
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen",
    "os.system", "os.popen",
})
_EXEC_FUNCS = frozenset({"exec", "eval", "__import__", "importlib.import_module", "runpy.run_path", "runpy.run_module"})
_WRITE_MODE_RE = re.compile(r"[rwaxbt+U]{1,4}(?::[a-z0-9]*)?")


def _dotted(node: object) -> str:
    import ast

    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _const_str(node: object) -> str | None:
    import ast

    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _mode_is_write(node: object) -> bool:
    s = _const_str(node)
    if s is None:
        return True  # a computed mode may be a write
    return bool(_WRITE_MODE_RE.fullmatch(s)) and any(ch in s for ch in "wax+")


def _process_command(call: object) -> str | None:
    """The literal command of a process call, or None when it is not a literal."""
    import ast

    args = getattr(call, "args", [])
    if not args:
        return None
    first = args[0]
    s = _const_str(first)
    if s is not None:
        return s
    if isinstance(first, (ast.List, ast.Tuple)):
        items = [_const_str(e) for e in first.elts]
        if items and all(i is not None for i in items):
            # quote arguments with spaces so the shell classifier sees one operand ('scratch/my script.py')
            return " ".join(f'"{i}"' if i and any(c.isspace() for c in i) else i for i in items if i is not None)
        # Variable arguments: acceptable only for a read-only program (git read subcommand, search tools)
        prog = (items[0] or "").replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") if items else ""
        sub = items[1] if len(items) > 1 else None
        if prog in _READONLY_PROGRAMS or (prog == "git" and sub in _GIT_READ_SUBS):
            return " ".join(i if i is not None else "VAR" for i in items)
    return None


_READONLY_PROGRAMS = frozenset({"rg", "grep", "findstr", "wc", "head", "tail", "cat", "type", "ls", "dir", "where", "which", "file"})
_GIT_READ_SUBS = frozenset({
    "status", "diff", "log", "show", "blame", "grep", "ls-files", "ls-tree", "rev-parse", "describe", "shortlog",
    "cat-file", "check-ignore", "ls-remote", "rev-list", "for-each-ref", "merge-base", "name-rev",
})


def _import_aliases(tree: object) -> dict[str, str]:
    """Local name -> dotted origin, from ``import os as o`` and ``from os import remove as r``."""
    import ast

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):  # type: ignore[arg-type]
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                if a.name != "*":
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _call_is_sink(call: object, nested: list[str], aliases: dict[str, str] | None = None) -> bool:
    import ast

    assert isinstance(call, ast.Call)
    full = _dotted(call.func)
    head = full.split(".", 1)[0]
    if aliases and head in aliases:
        full = aliases[head] + full[len(head):]
    last = full.rsplit(".", 1)[-1]
    kwargs = {k.arg: k.value for k in call.keywords if k.arg}

    if last in _OPEN_LIKE or full in _OPEN_MODULE_FUNCS:
        if full == "os.open" or full.endswith(".os.open"):
            pass  # handled below
        else:
            mode = kwargs.get("mode")
            if mode is None and len(call.args) >= 2:
                mode = call.args[1]
            if mode is None and "." in full and len(call.args) >= 1:
                s0 = _const_str(call.args[0])
                if s0 is not None and _WRITE_MODE_RE.fullmatch(s0):
                    mode = call.args[0]  # Path.open(mode): the mode is the first argument
            return mode is not None and _mode_is_write(mode)
    if full in ("os.open", "posix.open", "nt.open"):
        flags = call.args[1] if len(call.args) >= 2 else kwargs.get("flags")
        if flags is None:
            return True
        names = {n.attr if isinstance(n, ast.Attribute) else n.id for n in ast.walk(flags) if isinstance(n, (ast.Attribute, ast.Name))}
        if names & {"O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC", "O_EXCL", "O_TEMPORARY"}:
            return True
        return "O_RDONLY" not in names  # O_RDONLY | O_BINARY | O_NOINHERIT ... is a read
    if "mode" in kwargs and _mode_is_write(kwargs["mode"]):
        return True
    if last in _SINK_NAMES:
        return True
    if last in _FS_ONLY:
        return full.startswith(_FS_ONLY[last])
    if last == "rename":
        # os.rename(a, b) / Path.rename(t) write; DataFrame.rename(columns=...) is in memory
        if full.startswith("os."):
            return True
        return bool(call.args) and not (kwargs.keys() & {"columns", "index", "axis", "mapper", "inplace"}) and not isinstance(
            call.args[0], ast.Dict
        )
    if last in ("input", "FileInput") and full.startswith("fileinput"):
        inplace = kwargs.get("inplace", call.args[1] if len(call.args) >= 2 else None)
        return inplace is not None and not (isinstance(inplace, ast.Constant) and not inplace.value)
    if last == "extract":
        return bool(call.args) and not full.endswith(".str.extract")  # bs4 tag.extract() is in memory
    if last in _TO_WRITERS:
        return bool(call.args) or any(k in _TO_PATH_KWARGS for k in kwargs)
    if last == "dump":
        return len(call.args) + len(kwargs) >= 2
    if last == "write":
        receiver = full.rsplit(".", 1)[0] if "." in full else ""
        return receiver not in ("sys.stdout", "sys.stderr", "sys.stdout.buffer", "sys.stderr.buffer")
    if last == "replace":
        return full == "os.replace" or (len(call.args) == 1 and not kwargs)
    if full in ("logging.basicConfig", "basicConfig"):
        return "filename" in kwargs
    if last == "connect" and full.split(".")[0] in ("sqlite3", "duckdb"):
        first = call.args[0] if call.args else kwargs.get("database")
        return _const_str(first) != ":memory:"
    if last in ("mkstemp", "mkdtemp", "NamedTemporaryFile"):
        return "dir" in kwargs
    if full in _PROCESS_FUNCS or re.fullmatch(r"os\.(exec|spawn)\w*", full):
        cmd = _process_command(call)
        if cmd is None:
            return True
        nested.append(cmd)
        return False
    if full in _EXEC_FUNCS:
        return True
    return False


# Text markers for Python that does not parse (PowerShell quoting can mangle it) and for Node.
_PY_FALLBACK_RE = re.compile(
    r"\b(?:" + "|".join(sorted(_SINK_NAMES | _TO_WRITERS)) + r")\s*\("
    r"|\bshutil\.(?:copy|move)\(|\bos\.(?:remove|rename|replace|link|open)\("
    r"|\bopen\([^)]*,\s*(?:mode\s*=\s*)?['\"][^'\"]*[wax+][^'\"]*['\"]"
    r"|(?<!sys\.stdout)(?<!sys\.stderr)\.write\("
    r"|(?<!literal_)\beval\(|\bexec\(|\bsubprocess\b|\bos\.(?:system|popen)\(|\bdump\(|\burlretrieve\("
    r"|\bconnect\(|\bbasicConfig\("
)
_NODE_RE = re.compile(
    r"writeFile|appendFile|createWriteStream|\bftruncate|\btruncate|rmSync|\bfs\.rm\b|\brmdir|\bunlink|\brename"
    r"|\bmkdir|copyFile|cpSync|\bfs\.cp\b|\bsymlink|\blink(?:Sync)?\(|\bchmod|\butimes|child_process|execSync"
    r"|\bspawn|\bexec\(|new\s+Database\(|\.rm\(|\.cp\(|(?<![\w.$])(?:rm|cp)\("
)
_NODE_OPEN_RE = re.compile(r"\bopen(?:Sync)?\(\s*[^,()]+,\s*([^,()]+)")


def python_inline(code: str, full: bool = False) -> InlineVerdict:
    """Detect write sinks in Python code; inline mode stops at the first sink.

    With ``full=True`` (script files), collects all sinks, nested commands, strings, imports, and literal sys.path
    directories, and reports parse failures via ``parsed=False``.
    """
    try:
        import ast

        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        if full:
            return InlineVerdict(has_sink=False, parsed=False)
        sink = bool(_PY_FALLBACK_RE.search(code))
        return InlineVerdict(has_sink=sink, strings=_literal_strings(code) if sink else ())
    nested: list[str] = []
    aliases = _import_aliases(tree)
    if full:
        return _python_full(tree, aliases)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_is_sink(node, nested, aliases):
            consts = tuple(
                n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.strip()
            )
            return InlineVerdict(has_sink=True, strings=consts[:200])
    return InlineVerdict(has_sink=False, nested_commands=tuple(nested))


_LITERAL_RE = re.compile(r"'([^'\n]{1,300})'|\"([^\"\n]{1,300})\"|`([^`\n]{1,300})`")


def _literal_strings(code: str) -> tuple[str, ...]:
    return tuple(next(g for g in m.groups() if g is not None) for m in _LITERAL_RE.finditer(code))[:200]


# Script files: no count cap, longer literals, template literals across lines.
_LITERAL_FULL_RE = re.compile(r"'([^'\n]{1,1000})'|\"([^\"\n]{1,1000})\"|`([^`]{1,4000})`")


def _python_full(tree: object, aliases: dict[str, str]) -> InlineVerdict:
    import ast

    nested: list[str] = []
    sink = False
    call_funcs: set[int] = set()
    imports: list[tuple[str, int, tuple[str, ...]]] = []
    path_dirs: list[tuple[str, bool]] = []
    for node in ast.walk(tree):  # type: ignore[arg-type]
        if isinstance(node, ast.Call):
            call_funcs.add(id(node.func))
            if _call_is_sink(node, nested, aliases):
                sink = True
            fn = _dotted(node.func)
            if fn in ("sys.path.insert", "sys.path.append"):
                arg = node.args[1] if fn.endswith("insert") and len(node.args) > 1 else (node.args[0] if node.args else None)
                d = _const_str(arg)
                if d:
                    path_dirs.append((d, fn.endswith("insert")))
        elif isinstance(node, ast.Import):
            imports.extend((a.name, 0, ()) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append((node.module or "", node.level, tuple(a.name for a in node.names)))
    if not sink:
        # A sink referenced without being called (fn = open; w = p.write_text) is called later through the alias.
        for node in ast.walk(tree):  # type: ignore[arg-type]
            if id(node) in call_funcs:
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id == "open":
                sink = True
                break
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                dotted = _dotted(node)
                head = dotted.split(".", 1)[0]
                if head in aliases:
                    dotted = aliases[head] + dotted[len(head):]
                receiver = dotted.rsplit(".", 1)[0]
                if node.attr in ("write", "open") and receiver in ("sys.stdout", "sys.stderr", "sys.stdout.buffer", "sys.stderr.buffer"):
                    continue
                if (
                    node.attr in _SINK_NAMES
                    or node.attr in _TO_WRITERS
                    or node.attr in ("write", "open")
                    or (node.attr in _FS_ONLY and dotted.startswith(_FS_ONLY[node.attr]))
                    or (node.attr in ("rename", "replace") and dotted.startswith("os."))
                ):
                    sink = True
                    break
    strings = tuple(
        n.value
        for n in ast.walk(tree)  # type: ignore[arg-type]
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.strip()
    )
    return InlineVerdict(
        has_sink=sink,
        nested_commands=tuple(nested),
        strings=strings,  # always: a sink in an imported helper can pair with a literal in the caller
        parsed=True,
        imports=tuple(imports),
        path_dirs=tuple(path_dirs),
    )


def node_inline(code: str, full: bool = False) -> InlineVerdict:
    def lits() -> tuple[str, ...]:
        if not full:
            return _literal_strings(code)
        # JS source escapes: 'C:\\ws\\docs' is the path C:\ws\docs (a doubled backslash is not a UNC prefix)
        return tuple(
            next(g for g in m.groups() if g is not None).replace("\\\\", "\\") for m in _LITERAL_FULL_RE.finditer(code)
        )

    if _NODE_RE.search(code):
        return InlineVerdict(has_sink=True, strings=lits())
    for m in _NODE_OPEN_RE.finditer(code):
        flag = m.group(1).strip()
        literal = re.fullmatch(r"['\"`]([^'\"`]*)['\"`]", flag)
        if literal is None or any(ch in literal.group(1) for ch in "wa+"):
            return InlineVerdict(has_sink=True, strings=lits())
    return InlineVerdict(has_sink=False)
