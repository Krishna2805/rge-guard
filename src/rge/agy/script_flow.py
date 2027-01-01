"""Proof-of-read taint analysis for local Python scripts.

Tracks *zone values* (literals or constant-folded expressions naming docs/protected locations, plus walks of the
project root) per scope (flow-insensitive, honouring `global`/`nonlocal` and local function calls). A script needs
no approval only when every use of every zone value is proven to be a read; any other use yields a `Finding`.

Limits: runtime-computed values (env, input, network), calls to unknown methods, files changed between check and
run, dynamically built `exec`/`eval` strings, and compiled modules.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from typing import Callable

__all__ = ["Finding", "FlowResult", "analyze", "coding_problem"]

MAX_VISITS = 50_000  # walk steps per file; beyond this the file is reported as not inspected
MAX_FOLD_LEN = 4096
MAX_FINDINGS = 200
ROOT_ZONE = "<project root>"


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    zone: str  # the zone value as written (folded), or ROOT_ZONE for a walk of the project root
    verb: str  # "written by" | "passed to" | "walked by"
    callee: str  # what received it
    sure: bool = False  # write mode, write flags, or destination position written in the call itself


@dataclass
class FlowResult:
    findings: list[Finding] = field(default_factory=list)
    uninspected: str | None = None
    overflow: bool = False  # True if findings hit MAX_FINDINGS
    path_dirs: list[tuple[str, bool]] = field(default_factory=list)  # folded sys.path entries


_CODING_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_SAFE_CODINGS = {"utf-8", "utf8", "utf_8", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1", "iso8859-1",
                 "cp1252", "utf-8-sig"}


def coding_problem(data: bytes) -> str | None:
    """Reject non-UTF-8/ASCII/Latin-1 PEP 263 coding cookies on lines 1-2, which CPython would decode differently."""
    for line in data.split(b"\n", 2)[:2]:
        m = _CODING_RE.match(line)
        if m:
            enc = m.group(1).decode("ascii", "replace").lower()
            if enc not in _SAFE_CODINGS:
                return f"source encoding {enc} not inspected"
    return None


# Constant folding

_PATH_CTORS = {
    "Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath", "pathlib.Path",
    "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath", "pathlib.PurePosixPath", "pathlib.PureWindowsPath",
}
_JOIN_FUNCS = {"os.path.join", "posixpath.join", "ntpath.join", "path.join"}
_PASS_FUNCS = {"str", "os.fspath", "os.path.abspath", "os.path.normpath", "os.path.realpath", "os.path.normcase",
               "os.fsencode", "os.fsdecode", "bytes", "os.path.expanduser", "os.path.expandvars"}
_HOME_VARS = re.compile(r"^(?:\$HOME|\$\{HOME\}|\$USERPROFILE|\$\{USERPROFILE\}|%USERPROFILE%|%HOME%)(?=[/\\]|$)", re.I)


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func, aliases) + "()")
    else:
        parts.append("?")
    full = ".".join(reversed(parts))
    head = full.split(".", 1)[0]
    if head in aliases:
        full = aliases[head] + full[len(head):]
    return full


def _is_abs(p: str) -> bool:
    return p.startswith(("/", "\\")) or bool(re.match(r"^[A-Za-z]:", p))


def _join(parts: list[str]) -> str:
    """os.path.join / pathlib semantics: an absolute part discards everything before it."""
    out = ""
    for p in parts:
        if not out or _is_abs(p):
            out = p
        else:
            out = out.rstrip("/\\") + "/" + p
    return out


class _Folder:
    def __init__(self, aliases: dict[str, str], script: str, cwd: str | None) -> None:
        self.aliases = aliases
        self.script = script
        self.cwd = cwd
        self.cache: dict[int, str | None] = {}
        self.resolve_name: Callable[[ast.Name], ast.AST | None] | None = None
        self.is_local: Callable[[ast.AST], bool] | None = None

    def fold(self, node: ast.AST) -> str | None:
        key = id(node)
        if key not in self.cache:
            self.cache[key] = None  # cycles
            v = self._fold(node)
            self.cache[key] = v if v is None or len(v) <= MAX_FOLD_LEN else None
        return self.cache[key]

    def _fold(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return node.value
            if isinstance(node.value, bytes):  # bytes paths work as well
                return node.value.decode("latin-1")
            return None
        if isinstance(node, ast.Name) and node.id == "__file__":
            return self.script
        if isinstance(node, ast.Name) and self.resolve_name is not None:  # bound once
            bound = self.resolve_name(node)
            return self.fold(bound) if bound is not None else None
        if isinstance(node, ast.JoinedStr):
            out = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    out.append(v.value)
                elif isinstance(v, ast.FormattedValue) and v.format_spec is None:
                    inner = self.fold(v.value)
                    if inner is None:
                        return None
                    out.append(inner)
                else:
                    return None
            return "".join(out)
        if isinstance(node, ast.BinOp):
            left, right = self.fold(node.left), self.fold(node.right)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Div):
                return _join([left, right])
            if isinstance(node.op, ast.Mod) and "%s" in left:
                return left.replace("%s", right, 1)
            return None
        if isinstance(node, ast.Call):
            if self.is_local is not None and self.is_local(node.func):
                return None  # `def str(p): ...` is not the builtin
            fn = _dotted(node.func, self.aliases)
            if node.keywords:
                return None
            args = [self.fold(a) for a in node.args]
            if any(a is None for a in args):
                return None
            vals = [a for a in args if a is not None]
            if fn in _PATH_CTORS or fn in _JOIN_FUNCS:
                return _join(vals) if vals else "."
            if fn in ("os.path.expanduser", "os.path.expandvars") and len(vals) == 1:
                return _HOME_VARS.sub("~", vals[0])
            if fn in _PASS_FUNCS and len(vals) == 1:
                return vals[0]
            if fn == "os.path.basename" and len(vals) == 1:
                return vals[0].replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            if fn == "os.path.dirname" and len(vals) == 1:
                return os.path.dirname(vals[0].replace("\\", "/").rstrip("/")) or "."
            if fn in ("os.getcwd", "Path.cwd", "pathlib.Path.cwd") and not vals:
                return self.cwd
            if fn in ("Path.home", "pathlib.Path.home") and not vals:
                return "~"
            if isinstance(node.func, ast.Attribute):
                recv = self.fold(node.func.value)
                if recv is None:
                    return None
                attr = node.func.attr
                if attr == "joinpath":
                    return _join([recv, *vals])
                if attr == "removeprefix" and len(vals) == 1:
                    return recv[len(vals[0]):] if recv.startswith(vals[0]) else recv
                if attr == "removesuffix" and len(vals) == 1:
                    return recv[: -len(vals[0])] if vals[0] and recv.endswith(vals[0]) else recv
                if attr == "replace" and len(vals) in (2, 3) and not node.keywords:
                    return recv.replace(vals[0], vals[1], int(vals[2]) if len(vals) == 3 and vals[2].isdigit() else -1)
                if attr in ("strip", "lstrip", "rstrip") and len(vals) <= 1:
                    return getattr(recv, attr)(*vals)
                if attr == "relative_to" and len(vals) == 1:
                    r, b = recv.replace("\\", "/").rstrip("/"), vals[0].replace("\\", "/").rstrip("/")
                    return r[len(b) + 1 :] if b and r.startswith(b + "/") else None
                if attr in ("resolve", "absolute", "expanduser") and not vals:
                    return recv
                if attr == "format" and "{}" in recv:
                    out = recv
                    for v in vals:
                        out = out.replace("{}", v, 1)
                    return out
                if attr == "with_name" and len(vals) == 1:
                    return os.path.dirname(recv.replace("\\", "/")) + "/" + vals[0]
            return None
        if isinstance(node, ast.Attribute) and node.attr == "name":
            v = self.fold(node.value)
            return None if v is None else v.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            v = self.fold(node.value)
            return None if v is None else (os.path.dirname(v.replace("\\", "/").rstrip("/")) or ".")
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents" and \
                isinstance(node.slice, ast.Constant) and type(node.slice.value) is int and 0 <= node.slice.value < 32:
            v = self.fold(node.value.value)
            for _ in range(node.slice.value + 1):
                v = None if v is None else (os.path.dirname(v.replace("\\", "/").rstrip("/")) or ".")
            return v
        return None


# Scopes

class _Scope:
    def __init__(self, node: ast.AST, parent: _Scope | None) -> None:
        self.node = node
        self.parent = parent
        self.locals: set[str] = set()
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()
        self.is_class = isinstance(node, ast.ClassDef)


class _Scopes:
    """Python name resolution, enough for taint keys: a name belongs to the innermost scope that binds it (class
    bodies are not visible to nested functions), unless declared `global`/`nonlocal`."""

    def __init__(self, tree: ast.AST, parents: dict[int, ast.AST]) -> None:
        self.module = _Scope(tree, None)
        self.of: dict[int, _Scope] = {id(tree): self.module}
        self.parents = parents
        self._build(tree, self.module)

    def _build(self, node: ast.AST, scope: _Scope) -> None:
        for child in ast.iter_child_nodes(node):
            self._visit(child, scope)

    def _args(self, args: ast.arguments, inner: _Scope, outer: _Scope) -> None:
        for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
            inner.locals.add(a.arg)
        if args.vararg:
            inner.locals.add(args.vararg.arg)
        if args.kwarg:
            inner.locals.add(args.kwarg.arg)
        for d in [*args.defaults, *[k for k in args.kw_defaults if k is not None]]:
            self._build_expr(d, outer)

    def _build_expr(self, node: ast.AST, scope: _Scope) -> None:
        self._visit(node, scope)

    def _visit(self, node: ast.AST, scope: _Scope) -> None:
        self.of.setdefault(id(node), scope)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._build_def(node, scope)
            return
        if isinstance(node, ast.Lambda):
            inner = _Scope(node, scope)
            self.of[id(node)] = inner
            self._args(node.args, inner, scope)
            self._visit(node.body, inner)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            inner = _Scope(node, scope)
            self.of[id(node)] = inner
            for i, gen in enumerate(node.generators):
                self._visit(gen.iter, scope if i == 0 else inner)  # the first iterable runs outside
                self.of[id(gen)] = inner
                self._bind(gen.target, inner)
                self._visit(gen.target, inner)
                for cond in gen.ifs:
                    self._visit(cond, inner)
            for part in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]):
                self._visit(part, inner)
            return
        if isinstance(node, ast.Global):
            scope.globals.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            scope.nonlocals.update(node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            scope.locals.add(node.id)
        elif isinstance(node, ast.NamedExpr):
            # a walrus inside a comprehension binds in the enclosing function (PEP 572)
            target_scope = scope
            while target_scope.parent is not None and isinstance(target_scope.node, (ast.ListComp, ast.SetComp,
                                                                                       ast.DictComp, ast.GeneratorExp)):
                target_scope = target_scope.parent
            target_scope.locals.add(node.target.id)
            self.of[id(node.target)] = target_scope
            self._visit(node.value, scope)
            return
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name != "*":
                    scope.locals.add((a.asname or a.name).split(".", 1)[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            scope.locals.add(node.name)
        elif isinstance(node, ast.MatchAs) and node.name:
            scope.locals.add(node.name)
        elif isinstance(node, ast.MatchStar) and node.name:
            scope.locals.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            scope.locals.add(node.rest)
        for child in ast.iter_child_nodes(node):
            self._visit(child, scope)

    def _build_def(self, node: ast.AST, scope: _Scope) -> None:
        scope.locals.add(node.name)  # type: ignore[attr-defined]
        for d in node.decorator_list:  # type: ignore[attr-defined]
            self._visit(d, scope)
        inner = _Scope(node, scope)
        self.of[id(node)] = inner
        if isinstance(node, ast.ClassDef):
            for b in [*node.bases, *node.keywords]:
                self._visit(b, scope)
        else:
            self._args(node.args, inner, scope)  # type: ignore[attr-defined]
            if node.returns is not None:  # type: ignore[attr-defined]
                self._visit(node.returns, scope)  # type: ignore[attr-defined]
        for stmt in node.body:  # type: ignore[attr-defined]
            self._visit(stmt, inner)

    def _bind(self, target: ast.AST, scope: _Scope) -> None:
        for n in ast.walk(target):
            if isinstance(n, ast.Name):
                scope.locals.add(n.id)

    def scope_of(self, node: ast.AST) -> _Scope:
        cur: ast.AST | None = node
        while cur is not None:
            s = self.of.get(id(cur))
            if s is not None:
                return s
            cur = self.parents.get(id(cur))
        return self.module

    def resolve(self, name: str, scope: _Scope) -> int:
        """id of the scope node that owns `name` as seen from `scope`."""
        if name in scope.globals:
            return id(self.module.node)
        s: _Scope | None = scope
        first = True
        while s is not None:
            if not (s.is_class and not first):
                if name in s.locals and name not in s.globals and name not in s.nonlocals:
                    return id(s.node)
                if name in s.globals:
                    return id(self.module.node)
            first = False
            s = s.parent
        return id(self.module.node)


# Use walk

# Calls whose result still holds (or is derived from) the zone value: the walk continues from the call.
_DERIVE_FUNCS = {
    "os.path.dirname", "os.path.basename", "os.path.split", "os.path.splitext", "os.path.relpath",
    "os.path.commonpath", "os.path.commonprefix", "os.walk", "os.listdir", "os.scandir", "glob.glob", "glob.iglob",
    "sorted", "list", "tuple", "set", "frozenset", "reversed", "zip", "enumerate", "iter", "min", "max", "next",
    "fnmatch.filter", "itertools.chain", "copy.copy", "copy.deepcopy", "dict", "str.join",
    "collections.Counter", "collections.OrderedDict", "collections.deque", "collections.defaultdict",
}
# Calls that only read the zone value (their result says nothing a later write could use as a path).
_READ_FUNCS = {
    "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.getsize", "os.path.getmtime",
    "os.path.getctime", "os.path.getatime", "os.path.samefile", "os.path.lexists", "os.path.isabs", "os.stat",
    "os.lstat", "os.access", "fnmatch.fnmatch", "fnmatch.fnmatchcase", "print", "len", "repr", "isinstance",
    "shutil.which", "shutil.disk_usage", "warnings.warn", "bool", "hash", "id", "type", "any", "all", "range", "int",
    "float", "abs", "round", "filecmp.cmp", "mimetypes.guess_type", "hashlib.md5", "hashlib.sha256", "hashlib.sha1",
    "np.load", "numpy.load", "np.loadtxt", "numpy.loadtxt", "np.genfromtxt", "numpy.genfromtxt",
    "linecache.getline", "linecache.getlines", "tokenize.open", "imghdr.what", "json.dumps", "pprint.pprint",
    "pprint.pformat", "sys.exit", "os.path.getsize",
}
_LOG_CALL = re.compile(r"^(?:logging|logger|log|LOGGER|LOG|self\.logger|self\.log|_log|_logger)\."
                       r"(?:debug|info|warning|warn|error|critical|exception|log)$")
_READ_PREFIXES = ("pd.read_", "pandas.read_", "polars.read_", "pl.read_", "sys.stdout.write", "sys.stderr.write")
_DERIVE_PREFIXES = ("re.", "textwrap.", "difflib.")  # their results carry the text on
_PROCESS_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                  "subprocess.Popen", "os.system", "os.popen"}
# Methods called ON a zone value.
_READ_METHODS = {
    "read_text", "read_bytes", "exists", "is_file", "is_dir", "is_symlink", "is_absolute", "stat", "lstat",
    "samefile", "match", "is_relative_to", "as_uri", "startswith", "endswith", "find", "rfind", "index", "count",
    "isdigit", "isalpha", "isspace", "isalnum", "__contains__",
    # list/dict methods on a container of zone values: no file system effect
    "sort", "reverse", "clear", "remove", "discard", "append", "extend", "insert", "add", "update",
}
_PATH_METHODS = {
    "joinpath", "resolve", "absolute", "expanduser", "with_name", "with_suffix", "with_stem", "format",
    "removeprefix", "removesuffix", "lower", "upper", "casefold", "strip", "lstrip", "rstrip", "title", "encode",
    "decode", "split", "rsplit", "splitlines", "partition", "rpartition", "relative_to", "as_posix", "iterdir",
    "glob", "rglob", "walk", "__str__", "__fspath__", "items", "keys", "values", "get", "setdefault",
    "pop", "copy", "popitem", "popleft",  # return the elements
}
# Regex objects built from a zone value (re.compile(...)) and match objects: results carry (part of) the value on.
_REGEX_DERIVE_METHODS = {"search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "group", "groups",
                         "groupdict", "expand"}
_REGEX_READ_METHODS = {"start", "end", "span"}
_PATH_PROPS = {"parent", "parents", "anchor", "parts", "name", "stem", "suffix", "suffixes", "drive", "root", "path"}
_SCRIPT_EXTS = (".py", ".pyw", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".js", ".mjs", ".cjs",
                ".ts")
# `.replace()` is a string edit with 2-3 positional arguments (`_str_replace`); `Path.replace(target)` (one argument,
# a move) is not proven and falls through to "passed to".
_WRITE_METHODS = {
    "write_text", "write_bytes", "unlink", "rename", "rmdir", "mkdir", "touch", "chmod", "lchmod", "symlink_to",
    "hardlink_to", "link_to",
}
# Methods that receive a zone value as an ARGUMENT.
_ARG_READ_METHODS = {"startswith", "endswith", "find", "rfind", "index", "count", "__contains__",
                     "is_relative_to", "samefile"}
_ARG_DERIVE_METHODS = {"join", "format", "strip", "lstrip", "rstrip", "split", "rsplit", "partition",
                       "rpartition", "removeprefix", "removesuffix", "get", "joinpath", "relative_to", "with_name",
                       # rx.match(zone).group() is the zone; Path('.').glob('docs/*.md')
                       "match", "search", "fullmatch", "findall", "finditer", "sub", "subn", "glob", "rglob"}
_LAMBDA_SAFE_METHODS = {"lower", "upper", "casefold", "strip", "lstrip", "rstrip", "split", "rsplit", "startswith",
                        "endswith", "count", "find", "stat", "is_file", "is_dir", "exists"}
_ARG_CONTAINER_METHODS = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft",
                          "put", "__setitem__"}
_ARG_CONTENT_METHODS = {"write", "writelines", "write_text", "write_bytes", "send", "sendall"}  # data, not a path
_TEXT_KWARGS = {"help", "description", "epilog", "usage", "prog", "metavar", "msg", "message"}
_OPEN_FUNCS = {"open", "io.open", "codecs.open", "builtins.open", "io.FileIO", "_io.FileIO"}
_OPEN_NON_PATH_KWARGS = {"mode", "buffering", "encoding", "errors", "newline", "closefd"}
_WRITE_MODE_CHARS = set("wax+")
_OS_OPEN_READ_FLAGS = {"O_RDONLY", "O_BINARY", "O_TEXT", "O_NOINHERIT", "O_CLOEXEC", "O_SEQUENTIAL", "O_RANDOM",
                       "O_SHORT_LIVED", "O_NONBLOCK", "O_NOFOLLOW", "O_DIRECTORY", "O_NOCTTY", "O_NOATIME",
                       "O_LARGEFILE", "O_PATH"}
_ROOT_WALKERS = {"os.walk", "os.listdir", "os.scandir", "glob.glob", "glob.iglob", "os.fwalk"}
_RECURSIVE_WRITERS = {"shutil.rmtree", "shutil.move", "shutil.copytree", "os.removedirs", "os.rename", "os.replace"}
_SURE_DELETERS = {"os.remove", "os.unlink", "os.rmdir"}  # a literal path given to them is deleted


def _mode_reads(call: ast.Call, mode_pos: int) -> bool:
    """True when an open-like call's mode is known to be read-only (`opener=`, `**kw`, `*args` are unknown)."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg in (None, "opener") for k in call.keywords):
        return False
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > mode_pos:
        mode = call.args[mode_pos]
    if mode is None:
        return True
    return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and not (set(mode.value) & _WRITE_MODE_CHARS)


def _dotdot(node: ast.AST) -> bool:
    """A string literal whose first path segment is `..` (`'..'`, `'../x'`)."""
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and re.match(
        r"[\\/]*\.\.(?:[\\/]|$)", node.value) is not None


def _mode_writes(call: ast.Call, mode_pos: int) -> bool:
    """True when the call itself spells a write mode as a string literal."""
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > mode_pos and not any(isinstance(a, ast.Starred) for a in call.args[:mode_pos + 1]):
        mode = call.args[mode_pos]
    return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and bool(set(mode.value) & _WRITE_MODE_CHARS)


_OS_OPEN_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}


class _Climbed(str):
    """Zone value named by an unfolded climb (`.claude/skills/..`), marked by type so literals stay sure."""


def _value_sig(zone: str, zone_class: Callable[[str], str] | None) -> str:
    """Class signature used by both dedupe sets so an unsure climbed value never hides a sure one."""
    sig = zone if zone_class is None or zone == ROOT_ZONE else zone_class(zone)
    return "climbed:" + sig if isinstance(zone, _Climbed) else sig


def _dotdot_count(node: ast.AST) -> int:
    """How many `..` segments a string literal starts with (`'..'` 1, `'../..'` 2, `'../x'` 1)."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return 0
    n = 0
    for seg in re.split(r"[\\/]+", node.value.strip("/\\")):
        if seg != "..":
            break
        n += 1
    return n


FlagResolver = Callable[[ast.AST], "str | None"]


def _spelled_flag_name(node: ast.AST, aliases: dict[str, str] | None,
                       resolve: FlagResolver | None = None) -> str | None:
    """Resolve flag name (`os.O_X` or imported `O_X`); renamed aliases and local rebindings prove nothing."""
    if not isinstance(node, (ast.Attribute, ast.Name)):
        return None
    # Resolve in the owning scope: local `import os as f` is os; parameters or rebound names are None.
    full = resolve(node) if resolve is not None else _dotted(node, aliases or {})
    if not full:
        return None
    name = full.rsplit(".", 1)[-1]
    if isinstance(node, ast.Name) and name != node.id:
        return None
    if "." not in full or full.rsplit(".", 1)[0] not in ("os", "posix", "nt"):
        # `options.O_RDONLY` proves nothing; bare names count only when imported from os/posix/nt.
        return None
    return name


def _flag_name(node: ast.AST, aliases: dict[str, str] | None) -> str | None:
    """Resolve `os.O_WRONLY` / `O_WRONLY` through import aliases."""
    if isinstance(node, (ast.Attribute, ast.Name)):
        return _dotted(node, aliases or {}).rsplit(".", 1)[-1]
    return None


def _or_leaves(flags: ast.AST) -> list[ast.AST]:
    if isinstance(flags, ast.BinOp) and isinstance(flags.op, ast.BitOr):
        return _or_leaves(flags.left) + _or_leaves(flags.right)
    return [flags]


def _os_open_writes(flags: ast.AST | None, aliases: dict[str, str] | None = None,
                    resolve: FlagResolver | None = None) -> bool:
    """True when `os.open` flags include a write flag as a direct `|` operand (`|` cannot clear it)."""
    if flags is None:
        return False
    return any(_spelled_flag_name(leaf, aliases, resolve) in _OS_OPEN_WRITE_FLAGS for leaf in _or_leaves(flags))


def _os_open_reads(flags: ast.AST | None, aliases: dict[str, str] | None = None,
                   attributes_only: bool = False, resolve: FlagResolver | None = None) -> bool:
    """True only when every `|` operand is a known read-only flag name (e.g. `os.O_RDONLY | 1` is False)."""
    if flags is None:
        return False
    leaves = _or_leaves(flags)
    if attributes_only and not all(isinstance(leaf, ast.Attribute) for leaf in leaves):
        return False  # callers with scoped resolve pass attributes_only=False
    return all(_spelled_flag_name(leaf, aliases, resolve) in _OS_OPEN_READ_FLAGS for leaf in leaves)


def _glob_walks_root(pat: str) -> bool:
    """True if a relative glob's directory part has a wildcard (`**/x`, `d*/x`, `*/*.md`) reaching subdirs."""
    if _is_abs(pat) or pat.startswith(("~", "$", "%")):  # a home or environment folder is not the project
        return False
    segs = [g for g in pat.replace("\\", "/").split("/") if g not in ("", ".")]
    return any("**" in g for g in segs) or any(any(ch in g for ch in "*?[") for g in segs[:-1])


def _str_replace(call: ast.Call) -> bool:
    """`s.replace(old, new[, count])`: a string edit (Path.replace takes exactly one target)."""
    return 2 <= len(call.args) <= 3 and not call.keywords


def _safe_callable_name(fn: str) -> bool:
    """A key/map/filter function that only reads or derives (os.path.getmtime, len, os.path.basename, str.lower)."""
    return fn in _READ_FUNCS or fn in _DERIVE_FUNCS or fn in _PASS_FUNCS or fn in (
        "str", "str.lower", "str.upper", "str.casefold", "str.strip", "os.path.normcase", "os.path.normpath")


def _is_exception_name(fn: str) -> bool:
    last = fn.rsplit(".", 1)[-1]
    return last.endswith(("Error", "Exception", "Warning")) or last in ("Exception", "SystemExit")


def _literal_command(node: ast.AST) -> bool:
    """A process call's command that the shell classifier sees and classifies itself (inline_code nested_commands)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    return isinstance(node, (ast.List, ast.Tuple)) and bool(node.elts) and all(
        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts)


def analyze(
    source: str,
    script: str,
    is_zone: Callable[[str], bool],
    is_root: Callable[[str], bool],
    cwd: str | None,
    has_sink: bool = True,
    zone_class: Callable[[str], str] | None = None,
) -> FlowResult:
    """``zone_class`` (optional) maps a zone value to its path class; taint is kept per (name, class)."""
    res = FlowResult()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        res.uninspected = f"cannot parse {os.path.basename(script)}"
        return res
    try:
        return _analyze(tree, res, script, is_zone, is_root, cwd, zone_class)
    except RecursionError:
        res.findings.clear()
        res.uninspected = f"{os.path.basename(script)} too deeply nested to follow"
        return res


def _analyze(
    tree: ast.AST,
    res: FlowResult,
    script: str,
    is_zone: Callable[[str], bool],
    is_root: Callable[[str], bool],
    cwd: str | None,
    zone_class: Callable[[str], str] | None = None,
) -> FlowResult:
    aliases: dict[str, str] = {}
    parents: dict[int, ast.AST] = {}
    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_VISITS:
        res.uninspected = f"{os.path.basename(script)} too large to follow"
        return res
    for node in nodes:
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    scopes = _Scopes(tree, parents)
    mod_id = id(tree)
    # Imports per (scope, name): module-level ones are aliases; multiple targets or local imports resolve per scope.
    import_targets: dict[tuple[int, str], list[str]] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                name = a.asname or a.name.split(".", 1)[0]
                target = a.name if a.asname else name
                import_targets.setdefault((scopes.resolve(name, scopes.scope_of(node)), name), []).append(target)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                if a.name != "*":
                    name = a.asname or a.name
                    import_targets.setdefault((scopes.resolve(name, scopes.scope_of(node)), name), []).append(
                        f"{node.module}.{a.name}")
    for (sid, name), targets in import_targets.items():
        if sid == mod_id and len(set(targets)) == 1 and targets[0] != name:
            aliases[name] = targets[0]
    folder = _Folder(aliases, script, cwd)

    # name loads by (scope id, name); function definitions by (scope id, name) when bound exactly once
    loads: dict[tuple[int, str], list[ast.Name]] = {}
    bindings: dict[tuple[int, str], int] = {}
    funcs: dict[tuple[int, str], ast.AST] = {}
    for node in nodes:
        if isinstance(node, ast.Name):
            key = (scopes.resolve(node.id, scopes.scope_of(node)), node.id)
            if isinstance(node.ctx, ast.Load):
                loads.setdefault(key, []).append(node)
            else:
                bindings[key] = bindings.get(key, 0) + 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            outer = scopes.scope_of(parents.get(id(node), tree))
            key = (scopes.resolve(node.name, outer), node.name)
            bindings[key] = bindings.get(key, 0) + 1
            funcs[key] = node
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda) and len(node.targets) == 1 and \
                isinstance(node.targets[0], ast.Name):
            t = node.targets[0]
            funcs[(scopes.resolve(t.id, scopes.scope_of(t)), t.id)] = node.value

    # A bare name bound by the script is not the library builtin of that name.
    # Single `name = a.b.c` bindings alias `a.b.c`; any other binding marks it as an unknown local callee
    # (except methodless exception subclasses). Keyed by (owning scope, name) so local bindings do not leak.
    stores: dict[tuple[int, str], list[ast.AST]] = {}
    for node in nodes:
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            stores.setdefault((scopes.resolve(node.id, scopes.scope_of(node)), node.id), []).append(node)
    shadow: dict[tuple[int, str], str | None] = {}
    for key, sts in stores.items():
        par0 = parents.get(id(sts[0]))
        if len(sts) == 1 and key not in import_targets and isinstance(par0, ast.Assign) and len(par0.targets) == 1 \
                and par0.targets[0] is sts[0] and isinstance(par0.value, (ast.Name, ast.Attribute)):
            shadow[key] = _dotted(par0.value, aliases) or None
        else:
            shadow[key] = None
    for key, targets in import_targets.items():
        if key in shadow or len(set(targets)) > 1:
            shadow[key] = None  # imported and also assigned, or imported twice: unknown
        elif key[0] != mod_id:
            shadow[key] = targets[0]  # a function-local import
    params: set[tuple[int, str]] = set()
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):  # e.g. `def f(print)`
            a_ = node.args
            for p in [*a_.posonlyargs, *a_.args, *a_.kwonlyargs, *([a_.vararg] if a_.vararg else []),
                      *([a_.kwarg] if a_.kwarg else [])]:
                shadow[(id(node), p.arg)] = None
                params.add((id(node), p.arg))
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            outer = scopes.scope_of(parents.get(id(node), tree))
            key = (scopes.resolve(node.name, outer), node.name)
            if isinstance(node, ast.ClassDef):
                has_methods = any(isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) for b in node.body)
                if not has_methods and _is_exception_name(node.name):
                    continue
            shadow[key] = None

    def flag_dotted(node: ast.AST, depth: int = 0) -> str | None:
        """Resolve a flag expression's dotted name in its owning scope (bounded chain of single-assignment aliases)."""
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name):
            return None
        key = (scopes.resolve(root.id, scopes.scope_of(root)), root.id)
        tail = _dotted(node, {})[len(root.id):]
        if key in shadow:
            sts = stores.get(key, [])
            # a parameter stays unknown even when also assigned in the function
            par0 = parents.get(id(sts[0])) if len(sts) == 1 and key not in import_targets and \
                key not in params else None
            if isinstance(par0, ast.Assign) and len(par0.targets) == 1 and par0.targets[0] is sts[0] and \
                    isinstance(par0.value, (ast.Name, ast.Attribute)):
                inner = flag_dotted(par0.value, depth + 1) if depth < 8 else None
                return inner + tail if inner else None
            base = shadow[key]
            if base is None:
                return None
        else:
            base = aliases.get(root.id, root.id)
        return base + tail

    def callee(func: ast.AST) -> tuple[str, bool]:
        """(dotted name, own local callee)."""
        if isinstance(func, ast.Name):
            key = (scopes.resolve(func.id, scopes.scope_of(func)), func.id)
            if key in shadow:
                target = shadow[key]
                return (target, False) if target and target != func.id else (func.id, True)
        return _dotted(func, aliases), False

    folder.is_local = lambda func: callee(func)[1]

    def safe_callable(node: ast.AST | None) -> bool:  # `len = os.remove` is not len
        if isinstance(node, ast.Lambda):  # `key=lambda p: p.name`
            for sub in ast.walk(node.body):
                if isinstance(sub, (ast.Lambda, ast.NamedExpr)):
                    return False
                if isinstance(sub, ast.Call):
                    if isinstance(sub.func, ast.Attribute) and sub.func.attr in _LAMBDA_SAFE_METHODS:
                        continue
                    f_name, f_local = callee(sub.func)
                    if f_local or not _safe_callable_name(f_name):
                        return False
            return True
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        fn, local = callee(node)
        return not local and _safe_callable_name(fn)

    def has_callback(call: ast.Call) -> bool:  # lambda or own function receives derived values
        for a in [*call.args, *(k.value for k in call.keywords)]:
            if isinstance(a, ast.Lambda) and not safe_callable(a):  # read-only lambda is safe
                return True
            if isinstance(a, ast.Name) and (scopes.resolve(a.id, scopes.scope_of(a)), a.id) in funcs:
                return True
        return False

    # calls of each own function, for container arguments filled inside it
    calls_to: dict[int, list[ast.Call]] = {}
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fd = funcs.get((scopes.resolve(node.func.id, scopes.scope_of(node)), node.func.id))
            if fd is not None:
                calls_to.setdefault(id(fd), []).append(node)
    defs_by_id = {id(f): f for f in funcs.values()}

    def taint_callers(recv: ast.Name, zone: str) -> None:
        fd = defs_by_id.get(scopes.resolve(recv.id, scopes.scope_of(recv)))
        if fd is None or not isinstance(fd, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return
        params = [p.arg for p in [*fd.args.posonlyargs, *fd.args.args]]
        if recv.id not in params and recv.id not in [p.arg for p in fd.args.kwonlyargs]:
            return
        for call in calls_to.get(id(fd), []):
            arg: ast.AST | None = None
            if recv.id in params and params.index(recv.id) < len(call.args):
                arg = call.args[params.index(recv.id)]
            else:
                arg = next((k.value for k in call.keywords if k.arg == recv.id), None)
            if isinstance(arg, ast.Name):
                taint_target(arg, zone, call)

    cap_ranks: list[int] = []
    cap_low: list[int] = []

    def rank(f: Finding) -> int:
        cls = zone_class(f.zone) if zone_class is not None else ""
        if cls.startswith("fb:"):  # a fallback value only asks; it never outranks a sure write
            return 1
        return (4 if "Protected" in cls else 2 if "AgentInstructions" in cls else 0) + int(f.sure)


    def add(node: ast.AST, zone: str, verb: str, callee: str, sure: bool = False) -> None:
        # Values from an unfolded climb use _Climbed so they stay unsure even if a literal matches.
        f = Finding(script, getattr(node, "lineno", 0), zone, verb, callee, sure and not isinstance(zone, _Climbed))
        if len(res.findings) < MAX_FINDINGS:
            res.findings.append(f)
            return
        res.overflow = True  # at the cap a protected or sure finding replaces a lesser one
        if not cap_ranks:
            cap_ranks.extend(rank(x) for x in res.findings)
        r = rank(f)
        low = cap_low[0] if cap_low else min(range(len(cap_ranks)), key=cap_ranks.__getitem__)
        if cap_ranks[low] < r:  # at most 5 raises per slot, so the scan below runs a bounded number of times
            res.findings[low], cap_ranks[low] = f, r
            low = min(range(len(cap_ranks)), key=cap_ranks.__getitem__)
        cap_low[:] = [low]

    # Names bound once to `name = value` (e.g. `root = "."; os.walk(root)`) are resolved too.
    single: dict[tuple[int, str], ast.AST] = {}
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            t = node.targets[0]
            key = (scopes.resolve(t.id, scopes.scope_of(t)), t.id)
            if bindings.get(key, 0) == 1 and key not in import_targets:
                single[key] = node.value
    folder.resolve_name = lambda n: single.get((scopes.resolve(n.id, scopes.scope_of(n)), n.id)) \
        if isinstance(n.ctx, ast.Load) else None

    def written_file(recv: ast.AST) -> str | None:
        """The literal file a `.write()` receiver writes: open(LIT, ...), Path(LIT), or a name bound to one (also by
        `with open(LIT) as f`)."""
        node = recv
        if isinstance(node, ast.Name):
            key = (scopes.resolve(node.id, scopes.scope_of(node)), node.id)
            node = single.get(key) or next((w.context_expr for w in nodes if isinstance(w, ast.withitem) and
                                            isinstance(w.optional_vars, ast.Name) and w.optional_vars.id == node.id),
                                           None) or node
        if isinstance(node, ast.Call):
            fn = _dotted(node.func, aliases)
            if (fn in _OPEN_FUNCS or fn in _PATH_CTORS) and node.args:
                return folder.fold(node.args[0])
        return folder.fold(node)

    # sys.path entries built from __file__ and literals
    for node in nodes:
        if isinstance(node, ast.Call):
            fn = _dotted(node.func, aliases)
            if fn in ("sys.path.insert", "sys.path.append"):
                arg = node.args[1] if fn.endswith("insert") and len(node.args) > 1 else (node.args[0] if node.args else None)
                d = folder.fold(arg) if arg is not None else None
                if d:
                    res.path_dirs.append((d, fn.endswith("insert")))

    tainted: set[tuple[tuple[int, str], str]] = set()  # (name key, zone class signature)
    zones_of: dict[tuple[int, str], int] = {}
    returned: set[tuple[int, str]] = set()
    work: list[tuple[ast.AST, str]] = []
    visits = [0]

    # Seeds 1: maximal folded expressions naming a zone (names are resolved via taint to avoid doubling walks).
    seed_folder = _Folder(aliases, script, cwd)
    seed_folder.is_local = folder.is_local
    for node in nodes:
        if not isinstance(node, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call, ast.Attribute, ast.Name)):
            continue
        v = seed_folder.fold(node)
        if v is None or not v.strip() or not is_zone(v):
            continue
        par = parents.get(id(node))
        if par is not None and isinstance(par, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Attribute, ast.FormattedValue)):
            pv = seed_folder.fold(par)
            if pv is not None and is_zone(pv):
                continue  # the parent is the maximal zone value
        work.append((node, v))


    def fold_named(node: ast.AST) -> str | None:
        for _ in range(4):
            if not isinstance(node, ast.Name) or node.id == "__file__":
                break
            nxt = single.get((scopes.resolve(node.id, scopes.scope_of(node)), node.id))
            if nxt is None:
                return None
            node = nxt
        return folder.fold(node)

    # seeds 2: walks of the project root (or a folder above it) reach docs and protected folders
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        fn = _dotted(node.func, aliases)
        root_arg: ast.AST | None = None
        if fn in ("glob.glob", "glob.iglob") and not node.args:  # glob.glob(pathname=...)
            kw = next((k.value for k in node.keywords if k.arg == "pathname"), None)
            pat = fold_named(kw) if kw is not None else None
            if pat is not None and _glob_walks_root(pat):
                work.append((node, ROOT_ZONE))
            continue
        if fn in _ROOT_WALKERS:
            if not node.args:
                if fn in ("os.walk", "os.listdir", "os.scandir", "os.fwalk"):
                    work.append((node, ROOT_ZONE))
                continue
            root_arg = node.args[0]
            if fn in ("glob.glob", "glob.iglob"):
                pat = fold_named(root_arg)
                if pat is not None and _glob_walks_root(pat):
                    work.append((node, ROOT_ZONE))
                    continue
        elif fn in _RECURSIVE_WRITERS:
            first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("path", "src")), None)
            v = fold_named(first) if first is not None else None
            if v is not None and is_root(v):
                add(node, ROOT_ZONE, "walked by", fn + "()")  # e.g. rmtree('.')
            continue
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("rglob", "glob", "iterdir", "walk"):
            root_arg = node.func.value
        if root_arg is None:
            continue
        v = fold_named(root_arg)
        if v is not None and is_root(v):
            work.append((node, ROOT_ZONE))

    def taint_key(key: tuple[int, str], zone: str) -> None:
        # one pass per (name, class of the value): a value of another class cannot hide this one
        sig = _value_sig(zone, zone_class)
        if (key, sig) in tainted:
            return
        zones_of[key] = zones_of.get(key, 0) + 1
        if zones_of[key] > 64:  # never a silent drop: too many values for one name -> not inspected
            res.uninspected = f"{os.path.basename(script)}: too many values for one name"
            return
        tainted.add((key, sig))
        for ld in loads.get(key, []):
            work.append((ld, zone))

    def taint_target(t: ast.AST, zone: str, at: ast.AST) -> None:
        if isinstance(t, ast.Name):
            taint_key((scopes.resolve(t.id, scopes.scope_of(t)), t.id), zone)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                taint_target(e, zone, at)
        elif isinstance(t, ast.Starred):
            taint_target(t.value, zone, at)
        else:
            add(at, zone, "passed to", "an attribute or item store")

    def call_own_function(call: ast.Call, arg: ast.AST, zone: str) -> bool:
        """A zone value passed to a function defined in this file taints the matching parameter there."""
        if not isinstance(call.func, ast.Name):
            return False
        key = (scopes.resolve(call.func.id, scopes.scope_of(call)), call.func.id)
        fdef = funcs.get(key)
        if fdef is None or bindings.get(key, 0) > 1:
            return False
        args = fdef.args  # type: ignore[attr-defined]
        fscope = id(fdef)
        params = [*args.posonlyargs, *args.args]
        target: str | None = None
        if isinstance(arg, ast.keyword):
            names = {p.arg for p in [*params, *args.kwonlyargs]}
            if arg.arg in names:
                target = arg.arg
            elif args.kwarg is not None:
                target = args.kwarg.arg
        elif isinstance(arg, ast.Starred):
            for p in params:
                taint_key((fscope, p.arg), zone)
            if args.vararg is not None:
                target = args.vararg.arg
        else:
            idx = call.args.index(arg) if arg in call.args else -1
            if any(isinstance(a, ast.Starred) for a in call.args[:max(idx, 0)]):
                for p in params:
                    taint_key((fscope, p.arg), zone)
                if args.vararg is not None:
                    target = args.vararg.arg
            elif 0 <= idx < len(params):
                target = params[idx].arg
            elif args.vararg is not None:
                target = args.vararg.arg
        if target is None:
            return False
        taint_key((fscope, target), zone)
        return True

    def walk(node: ast.AST, zone: str) -> None:
        cur = node
        climb = 0  # levels a step climbs when the folder cannot follow it
        while True:
            visits[0] += 1
            if visits[0] > MAX_VISITS:
                res.uninspected = f"{os.path.basename(script)} too large to follow"
                return
            if cur is not node and zone != ROOT_ZONE:  # an exactly folded step names the real path
                fv = folder.fold(cur)
                if fv is not None and fv.strip():
                    zone = fv
                elif climb and zone_class is not None and "AgentInstructions" in zone_class(zone) and \
                        "Protected" not in zone_class(zone):
                    # An unfolded climb out of an instruction dir steps up one `..` at a time until leaving it.
                    for _ in range(min(int(climb), 8)):
                        up_zone = _Climbed(zone.rstrip("/\\") + "/..")
                        up_cls = zone_class(up_zone)
                        if not up_cls or up_cls.startswith("var"):
                            break
                        zone = up_zone
                        if "AgentInstructions" not in up_cls:
                            break
                climb = 0
            par = parents.get(id(cur))
            if par is None:
                return
            # path building: the value stays a zone value
            if isinstance(par, ast.BinOp) and isinstance(par.op, (ast.Div, ast.Add)) and cur is par.left and _dotdot(
                    par.right):
                climb = _dotdot_count(par.right)  # `p / '..'`, `p + '/../x'`
            if isinstance(par, ast.JoinedStr):
                climb = sum(len(re.findall(r"(?:^|[\\/])\.\.(?=[\\/]|$)", v.value)) for v in par.values
                            if isinstance(v, ast.Constant) and isinstance(v.value, str))  # f"{p}/../x"
            if isinstance(par, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.List, ast.Tuple, ast.Set,
                                ast.Starred, ast.IfExp, ast.BoolOp, ast.ListComp, ast.SetComp, ast.GeneratorExp,
                                ast.Dict, ast.DictComp)):
                if isinstance(par, ast.IfExp) and cur is par.test:
                    return
                if isinstance(par, ast.Starred) and isinstance(parents.get(id(par)), ast.Call):
                    call = parents[id(par)]
                    if call_own_function(call, par, zone):  # type: ignore[arg-type]
                        cur = call
                        continue
                cur = par
                continue
            if isinstance(par, ast.Subscript):
                if cur is par.value:
                    cur = par
                    continue
                return  # used as an index
            if isinstance(par, ast.arguments):  # a default value: taints that parameter
                fdef = parents.get(id(par))
                pos = [*par.posonlyargs, *par.args]
                if cur in par.defaults:
                    p = pos[len(pos) - len(par.defaults) + par.defaults.index(cur)]
                    taint_key((id(fdef), p.arg), zone)
                elif cur in par.kw_defaults:
                    taint_key((id(fdef), par.kwonlyargs[par.kw_defaults.index(cur)].arg), zone)
                return
            if isinstance(par, ast.Attribute):
                gp = parents.get(id(par))
                if isinstance(gp, ast.Call) and gp.func is par:
                    m = par.attr
                    if m in _WRITE_METHODS:
                        add(gp, zone, "written by", f".{m}()", True)
                        return
                    if m == "open":
                        if _mode_reads(gp, 0):
                            return
                        add(gp, zone, "written by", ".open()", _mode_writes(gp, 0))
                        return
                    if m in ("sort", "max", "min") and any(
                            k.arg == "key" and not safe_callable(k.value) for k in gp.keywords):
                        add(gp, zone, "passed to", f".{m}(key=...)")
                        return
                    if m == "replace" and _str_replace(gp):
                        cur = gp  # a string edit of the zone value
                        continue
                    if m in _READ_METHODS or m in _REGEX_READ_METHODS:
                        return
                    if m in _REGEX_DERIVE_METHODS and has_callback(gp):
                        add(gp, zone, "passed to", f".{m}() with a callback")
                        return
                    if m in _PATH_METHODS or m in _REGEX_DERIVE_METHODS:
                        climb = 1 if m == "with_name" else (
                            sum(_dotdot_count(a) for a in gp.args) if m == "joinpath" else 0)
                        cur = gp
                        continue
                    add(gp, zone, "passed to", f".{m}()")
                    return
                if par.attr in _PATH_PROPS:
                    climb = 1 if par.attr in ("parent", "parents") else 0
                    cur = par
                    continue
                add(par, zone, "passed to", f".{par.attr}")
                return
            if isinstance(par, ast.keyword):
                call = parents.get(id(par))
                if isinstance(call, ast.Call) and par.arg not in (
                        "key", "cwd", "dir_fd", "src_dir_fd", "dst_dir_fd", "opener") and call_own_function(call, par, zone):
                    cur = call  # own function handles any keyword name
                    continue
                kfn, klocal = callee(call.func) if isinstance(call, ast.Call) else ("?", False)
                if par.arg in _TEXT_KWARGS and not klocal:
                    return
                if isinstance(call, ast.Call) and kfn in _OPEN_FUNCS and par.arg in _OPEN_NON_PATH_KWARGS:
                    return
                if isinstance(call, ast.Call):
                    fn = kfn
                    if fn in _OPEN_FUNCS and par.arg in ("file", "filename") and _mode_reads(
                            call, 0 if not call.args else 1):
                        return  # open(file=...)
                    if par.arg not in ("key", "cwd", "dir_fd", "src_dir_fd", "dst_dir_fd", "opener") and \
                            call_own_function(call, par, zone):
                        cur = call
                        continue
                    if (fn in _READ_FUNCS or _LOG_CALL.match(fn)) and par.arg not in ("file", "key"):
                        return
                    kw_flags = next((k.value for k in call.keywords if k.arg == "flags"), None)
                    if fn in ("os.open", "posix.open", "nt.open") and par.arg == "path" and kw_flags is not None and \
                            _os_open_reads(kw_flags, aliases, resolve=flag_dotted):
                        return  # like the positional read-only call
                    sure = (fn in _OPEN_FUNCS and par.arg in ("file", "filename") and _mode_writes(
                        call, 0 if not call.args else 1)) \
                        or (fn in _SURE_DELETERS and par.arg == "path") \
                        or (fn in ("os.open", "posix.open", "nt.open") and par.arg == "path" and _os_open_writes(
                            kw_flags, aliases, flag_dotted)) \
                        or (fn in _RECURSIVE_WRITERS and (par.arg == "dst" or (
                            fn != "shutil.copytree" and par.arg in ("path", "src", "name"))))
                    add(call, zone, "passed to", f"{fn}({par.arg}=...)", sure)
                    return
                add(par, zone, "passed to", f"?({par.arg}=...)")
                return
            if isinstance(par, ast.Call):
                if cur is par.func:
                    return
                fn, local = callee(par.func)
                if local:  # not the library function of that name
                    if call_own_function(par, cur, zone):
                        cur = par
                        continue
                    add(par, zone, "passed to", fn + "()")
                    return
                if fn in ("sorted", "min", "max") and any(
                        k.arg == "key" and not safe_callable(k.value) for k in par.keywords):
                    add(par, zone, "passed to", fn + "()")  # a callable receives it
                    return
                if fn in ("map", "filter"):
                    if par.args and cur is not par.args[0] and safe_callable(par.args[0]):
                        cur = par  # the result carries (derived) zone values
                        continue
                    add(par, zone, "passed to", fn + "()")
                    return
                if fn in _PATH_CTORS or fn in _JOIN_FUNCS or fn in _PASS_FUNCS or fn in _DERIVE_FUNCS or \
                        fn.startswith(_DERIVE_PREFIXES):
                    if has_callback(par):
                        add(par, zone, "passed to", fn + "() with a callback")
                        return
                    climb = 1 if fn == "os.path.dirname" else sum(  # count every `..`
                        _dotdot_count(a) for a in par.args if a is not cur)
                    cur = par
                    continue
                if fn in _RECURSIVE_WRITERS:
                    sure = fn != "shutil.copytree" or (len(par.args) > 1 and cur is par.args[1])
                    add(par, zone, "written by", fn + "()", sure)  # name rmtree/move/copytree/rename as writers
                    return
                if fn in ("os.open", "posix.open", "nt.open"):
                    flags = par.args[1] if len(par.args) >= 2 else next(
                        (k.value for k in par.keywords if k.arg == "flags"), None)
                    if cur is (par.args[0] if par.args else None) and _os_open_reads(flags, aliases, resolve=flag_dotted):
                        return
                    add(par, zone, "written by", fn + "()", _os_open_writes(flags, aliases, flag_dotted))
                    return
                if fn in _OPEN_FUNCS:
                    if cur is not (par.args[0] if par.args else None):
                        return  # mode or buffering argument is not a path
                    if _mode_reads(par, 1):
                        return
                    add(par, zone, "written by", fn + "()", _mode_writes(par, 1))
                    return
                if fn in _PROCESS_FUNCS and par.args and cur is par.args[0] and _literal_command(par.args[0]) and \
                        not any(k.arg == "executable" for k in par.keywords):
                    return  # the shell classifier classifies the literal command (inline_code nested_commands)
                if fn in _READ_FUNCS or _LOG_CALL.match(fn) or fn.startswith(_READ_PREFIXES) or _is_exception_name(fn):
                    return
                if isinstance(par.func, ast.Attribute) and cur is not par.func.value:
                    m = par.func.attr
                    if m in _ARG_READ_METHODS:
                        return
                    if m in _ARG_CONTENT_METHODS:
                        target = written_file(par.func.value)
                        if target and target.lower().endswith(_SCRIPT_EXTS):
                            add(par, zone, "written into", f"script {target}")
                        return  # text written into a file is data, not a path
                    if m in _ARG_DERIVE_METHODS or (m == "replace" and _str_replace(par)):
                        cur = par
                        continue
                    if m in _ARG_CONTAINER_METHODS:
                        recv = par.func.value
                        if isinstance(recv, ast.Name):
                            taint_target(recv, zone, par)
                            taint_callers(recv, zone)
                            return
                if call_own_function(par, cur, zone):
                    cur = par  # the result may carry the value
                    continue
                add(par, zone, "passed to", fn + "()", fn in _SURE_DELETERS and bool(par.args) and cur is par.args[0])
                return
            if isinstance(par, (ast.Assign, ast.AnnAssign)):
                if cur is par.value:
                    targets = par.targets if isinstance(par, ast.Assign) else [par.target]
                    for t in targets:
                        taint_target(t, zone, par)
                return
            if isinstance(par, ast.AugAssign):
                if cur is par.value:
                    taint_target(par.target, zone, par)
                return
            if isinstance(par, ast.NamedExpr):
                taint_target(par.target, zone, par)
                cur = par
                continue
            if isinstance(par, (ast.For, ast.AsyncFor)):
                if cur is par.iter:
                    taint_target(par.target, zone, par)
                return
            if isinstance(par, ast.comprehension):
                if cur is par.iter:
                    taint_target(par.target, zone, par)
                return
            if isinstance(par, ast.withitem):
                if cur is par.context_expr and par.optional_vars is not None:
                    taint_target(par.optional_vars, zone, par)
                return
            if isinstance(par, ast.Return):
                fdef = parents.get(id(par))
                while fdef is not None and not isinstance(fdef, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fdef = parents.get(id(fdef))
                if fdef is not None:
                    outer = scopes.scope_of(parents.get(id(fdef), tree))
                    key = (scopes.resolve(fdef.name, outer), fdef.name)
                    if funcs.get(key) is fdef and bindings.get(key, 0) <= 1:
                        # Follow call results once per (function, class) to bound recursion.
                        rsig = (id(fdef), _value_sig(zone, zone_class))
                        if rsig in returned:
                            return
                        returned.add(rsig)
                        for ld in loads.get(key, []):
                            call = parents.get(id(ld))
                            if isinstance(call, ast.Call) and call.func is ld:
                                work.append((call, zone))
                        return
                add(par, zone, "passed to", "a return value")
                return
            if isinstance(par, ast.Lambda):
                for key, f in funcs.items():
                    if f is par:
                        for ld in loads.get(key, []):
                            call = parents.get(id(ld))
                            if isinstance(call, ast.Call) and call.func is ld:
                                work.append((call, zone))
                        return
                add(par, zone, "passed to", "a lambda")
                return
            if isinstance(par, (ast.Compare, ast.Expr, ast.Assert, ast.If, ast.While, ast.UnaryOp, ast.Raise,
                                ast.Delete, ast.Global, ast.Nonlocal)):
                return
            if isinstance(par, (ast.Yield, ast.YieldFrom, ast.Await)):
                add(par, zone, "passed to", "a yield")
                return
            add(par, zone, "passed to", type(par).__name__)
            return

    while work:
        node, zone = work.pop()
        walk(node, zone)
        if res.uninspected:
            return res
    return res
