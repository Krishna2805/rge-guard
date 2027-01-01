"""Path normalization and resource classification for RGE."""

from __future__ import annotations

import functools
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterator


class ResourceClass(str, Enum):
    DOCS_DIR = "DOCS_DIR"
    HOOK_CONFIG = "HOOK_CONFIG"
    GOVERNANCE_FILES = "GOVERNANCE_FILES"
    IDE_USER_CONFIG = "IDE_USER_CONFIG"
    AGENT_INSTRUCTIONS = "AGENT_INSTRUCTIONS"  # instruction files (ask), carved out of HOOK_CONFIG
    WORKSPACE = "WORKSPACE"
    EXTERNAL = "EXTERNAL"
    UNRESOLVABLE = "UNRESOLVABLE"


DOCS_DIR = ResourceClass.DOCS_DIR
HOOK_CONFIG = ResourceClass.HOOK_CONFIG
GOVERNANCE_FILES = ResourceClass.GOVERNANCE_FILES
IDE_USER_CONFIG = ResourceClass.IDE_USER_CONFIG
AGENT_INSTRUCTIONS = ResourceClass.AGENT_INSTRUCTIONS
WORKSPACE = ResourceClass.WORKSPACE
EXTERNAL = ResourceClass.EXTERNAL
UNRESOLVABLE = ResourceClass.UNRESOLVABLE


def _get_env_case_insensitive(name: str) -> str | None:
    if name in os.environ:
        return os.environ[name]
    target = name.lower()
    for k, v in os.environ.items():
        if k.lower() == target:
            return v
    return None


def _get_user_home() -> str | None:
    user_profile = _get_env_case_insensitive("USERPROFILE")
    if user_profile and user_profile.strip():
        return user_profile.strip()
    home_drive = _get_env_case_insensitive("HOMEDRIVE")
    home_path = _get_env_case_insensitive("HOMEPATH")
    if home_drive and home_path and (home_drive + home_path).strip():
        return (home_drive + home_path).strip()
    home = _get_env_case_insensitive("HOME")
    if home and home.strip():
        return home.strip()
    return None


_RE_HOME_BRACE = re.compile(r"\$\{HOME\}", flags=re.IGNORECASE)
_RE_HOME_BARE = re.compile(r"\$HOME\b", flags=re.IGNORECASE)
_RE_ENV_WIN = re.compile(r"%([A-Za-z0-9_()]+)%")
_RE_ENV_PS = re.compile(r"\$env:([A-Za-z0-9_()]+)", flags=re.IGNORECASE)
_RE_ENV_PS_BRACE = re.compile(r"\$\{env:([A-Za-z0-9_()]+)\}", flags=re.IGNORECASE)
_RE_TRAIL_DOT_SPACE = re.compile(r"[\. ]+$")
_CTRL_TRANS = str.maketrans("", "", "".join(chr(i) for i in range(32)) + "\x7f")


def _has_home_reference(path: str) -> bool:
    if path.startswith("~") and (path == "~" or path.startswith("~/") or path.startswith("~\\")):
        return True
    if "$" in path and (_RE_HOME_BRACE.search(path) or _RE_HOME_BARE.search(path)):
        return True
    return False


def _expand_home_reference(path: str, home: str) -> str:
    if path == "~":
        path = home
    elif path.startswith("~/") or path.startswith("~\\"):
        path = home + "/" + path[2:]
    if "$" in path:
        path = _RE_HOME_BRACE.sub(lambda _: home, path)
        path = _RE_HOME_BARE.sub(lambda _: home, path)
    return path


def _expand_env_vars(path: str) -> str:
    if "%" not in path and "$" not in path:
        return path

    def repl_win(match: re.Match[str]) -> str:
        var_name = match.group(1)
        val = _get_env_case_insensitive(var_name)
        return val if val is not None else match.group(0)

    def repl_ps(match: re.Match[str]) -> str:
        var_name = match.group(1)
        val = _get_env_case_insensitive(var_name)
        return val if val is not None else match.group(0)

    if "%" in path:
        path = _RE_ENV_WIN.sub(repl_win, path)
    if "$" in path:
        path = _RE_ENV_PS.sub(repl_ps, path)
        path = _RE_ENV_PS_BRACE.sub(repl_ps, path)
    return path


def _clean_prefix_and_slashes(path: str) -> str:
    p = path.replace("\\", "/")
    if p.startswith("//?/"):
        p = p[4:]
        if p.lower().startswith("unc/"):
            p = "//" + p[4:]
    elif p.startswith("//./"):
        p = p[4:]
    if len(p) >= 3 and p[0] == "/" and p[1].isalpha() and p[2] == ":":
        p = p[1:]
    return p


def _is_abs_windows(path: str) -> bool:
    if len(path) >= 2 and path[0].isalpha() and path[1] == ":":
        return True
    if path.startswith("//"):
        return True
    return False


_PreparedConfig = tuple[
    tuple[tuple[str, str], ...],
    tuple[str, ...],
    tuple[str, ...],
    str,
    str,
]


class _PathMemo:
    """Per-decision resolution cache; never shared across threads or decisions."""

    __slots__ = ("resolved", "probes", "configs", "had_error")

    def __init__(self) -> None:
        self.resolved: dict[tuple[str, tuple[str, ...]], str] = {}
        self.probes: dict[str, str | None] = {}
        self.configs: dict[int, tuple[PathConfig, _PreparedConfig]] = {}
        self.had_error: bool = False


_PATH_CACHE: ContextVar[_PathMemo | None] = ContextVar("rge_path_cache", default=None)


@contextmanager
def _path_cache_scope() -> Iterator[None]:
    """Enable per-decision path resolution memory; always cleared on exit."""
    token = _PATH_CACHE.set(_PathMemo())
    try:
        yield
    finally:
        _PATH_CACHE.reset(token)


def _surely_absent(path: str) -> bool:
    """True only when the disk says so. `os.path.exists` also answers False when a folder cannot be read right now.
    Limit: a disk that wrongly reports "not found" twice in a row is believed until the decision ends."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError as exc:
        return getattr(exc, "winerror", None) == 123  # not a valid name: it can never exist
    except ValueError:
        return False
    return False


def _probe_real_clean(path: str, memo: _PathMemo | None) -> tuple[str | None, bool, bool]:
    """(cleaned real path or None if it does not exist, sure, raised). The answer is the one a plain exists() and
    realpath() give; only a sure one is remembered. Both calls hide most disk errors, so `sure` is checked apart."""
    if memo is not None and path in memo.probes:
        return memo.probes[path], True, False
    try:
        real_clean: str | None = None
        sure = True
        if os.path.exists(path):
            if memo is None:
                real = os.path.realpath(path)
            else:
                try:
                    real = os.path.realpath(path, strict=True)
                except OSError:
                    sure = False
                    real = os.path.realpath(path)
            real_clean = _clean_prefix_and_slashes(real)
        elif memo is not None:
            sure = _surely_absent(path)
    except Exception:
        if memo is not None:
            memo.had_error = True
        return None, False, True
    if memo is not None:
        if sure:
            memo.probes[path] = real_clean
        else:
            memo.had_error = True
    return real_clean, sure, False


def _resolve_longest_existing_ancestor(drive: str, stack: list[str]) -> str:
    memo = _PATH_CACHE.get()
    key = (drive, tuple(stack))
    if memo is not None:
        cached = memo.resolved.get(key)
        if cached is not None:
            return cached
    result, sure = _resolve_on_disk(drive, stack, memo)
    if memo is not None and sure:
        memo.resolved[key] = result
    return result


def _resolve_on_disk(drive: str, stack: list[str], memo: _PathMemo | None) -> tuple[str, bool]:
    """The resolved path, and whether every disk answer behind it was sure."""
    prefix = drive if drive else ""
    full_path = (prefix + "/" + "/".join(stack)) if prefix else ("/" + "/".join(stack) if stack else "/")

    real_clean, sure, _ = _probe_real_clean(full_path, memo)
    if real_clean is not None:
        if len(real_clean) > 3 and real_clean.endswith("/"):
            real_clean = real_clean.rstrip("/")
        return real_clean.lower(), sure

    for i in range(len(stack) - 1, -1, -1):
        if i > 0:
            candidate = (prefix + "/" + "/".join(stack[:i])) if prefix else ("/" + "/".join(stack[:i]))
        else:
            candidate = (prefix + "/") if prefix else "/"

        real_clean, probe_sure, raised = _probe_real_clean(candidate, memo)
        sure = sure and probe_sure
        if raised:
            break
        if real_clean is not None:
            base = real_clean.rstrip("/")
            return ((base + "/" if base else "/") + "/".join(stack[i:])).lower(), sure

    return full_path.lower(), sure


def _base_dir(cwd: str | None, workspace_root: str) -> str | None:
    """Folder relative paths resolve against (cwd, or workspace_root if unset).

    Returns None when a relative cwd climbs above workspace_root, making relative paths under it unresolvable.
    """
    ws_clean = _clean_prefix_and_slashes(str(workspace_root or "").strip())
    base = cwd if (cwd is not None and str(cwd).strip()) else workspace_root
    base_clean = _clean_prefix_and_slashes(str(base or "").strip())
    if _is_drive_relative(base_clean):
        # a drive-relative cwd (`C:`, `C:sub`) on the workspace's drive is relative to the workspace root
        if ws_clean[:2].lower() != base_clean[:2].lower():
            return base_clean[:2] + "/" + base_clean[2:].lstrip("/")
        base_clean = base_clean[2:]
    elif _is_abs_windows(base_clean):
        return base_clean
    depth = 0
    for seg in base_clean.split("/"):
        if seg == "..":
            depth -= 1
            if depth < 0:
                return None
        elif seg not in ("", ".") and re.sub(r"[. ]+$", "", seg):  # `...` collapses to nothing, as in normalize
            depth += 1
    return ws_clean.rstrip("/") + "/" + base_clean.lstrip("/")


def _is_drive_relative(p: str) -> bool:
    """`C:` or `C:foo` (no slash after the colon), after slash cleaning."""
    return len(p) >= 2 and p[0].isalpha() and p[1] == ":" and p[2:3] != "/"


def normalize_path(raw: str | None, cwd: str | None, workspace_root: str, resolve: bool = True) -> str:
    if raw is None or not isinstance(raw, str) or "\x00" in raw or len(raw) > 32768:
        return ""
    if not raw.strip():
        return ""

    if _has_home_reference(raw):
        user_home = _get_user_home()
        if not user_home:
            return ""
        raw = _expand_home_reference(raw, user_home)

    expanded = _expand_env_vars(raw)
    p = _clean_prefix_and_slashes(expanded)

    # Drive-relative paths (`C:foo`, `C:`) resolve against base on the base drive; other drives default to their root.
    if _is_drive_relative(p):
        base_dr = _base_dir(cwd, workspace_root)
        if base_dr is None:
            return ""  # the cwd climbs above the workspace: base unknown -> unresolvable
        ws_dr = _clean_prefix_and_slashes(str(workspace_root or "").strip())
        if base_dr[:2].lower() == p[:2].lower():
            p = base_dr.rstrip("/") + ("/" + p[2:] if p[2:] else "")
        elif ws_dr[:2].lower() == p[:2].lower():
            # After a drive change (`cd /d D:\x`), fall back to workspace_root for the workspace drive.
            p = ws_dr.rstrip("/") + ("/" + p[2:] if p[2:] else "")

    if not _is_abs_windows(p):
        base_clean = _base_dir(cwd, workspace_root)
        if base_clean is None:
            return ""  # the cwd climbs above the workspace: base unknown -> unresolvable
        if p.startswith("/"):
            drive = base_clean[:2] if (len(base_clean) >= 2 and base_clean[1] == ":") else ""
            p = drive + p
        else:
            p = base_clean.rstrip("/") + "/" + p

    if len(p) >= 2 and p[0].isalpha() and p[1] == ":":
        drive = p[:2].lower()
        rest = p[2:]
    elif p.startswith("//"):
        parts = p[2:].split("/", 2)
        if len(parts) >= 2:
            drive = f"//{parts[0].lower()}/{parts[1].lower()}"
            rest = "/" + parts[2] if len(parts) > 2 else ""
        else:
            drive = "//" + p[2:].lower()
            rest = ""
    else:
        drive = ""
        rest = p

    stack: list[str] = []
    for raw_seg in rest.split("/"):
        if not raw_seg:
            continue
        seg = raw_seg
        if ":" in seg:
            seg = seg.split(":", 1)[0]
        if seg not in (".", ".."):
            if "." in seg or " " in seg:
                seg = _RE_TRAIL_DOT_SPACE.sub("", seg)
            seg = seg.translate(_CTRL_TRANS)
            if not seg:
                continue
        if seg == ".":
            continue
        elif seg == "..":
            if stack:
                stack.pop()
        else:
            stack.append(seg.lower())

    # Classify UNC paths and remote drives lexically: touching them can stall the hook or leak SMB credentials.
    # resolve=False keeps links unresolved.
    if not resolve or drive.startswith("//") or (len(drive) == 2 and drive[1] == ":" and _drive_is_remote(drive)):
        return (drive + "/" + "/".join(stack)).lower()
    return _resolve_longest_existing_ancestor(drive, stack)


@functools.lru_cache(maxsize=32)
def _drive_type(drive: str) -> int:
    if os.name != "nt":
        return 3
    try:
        import ctypes

        return int(ctypes.windll.kernel32.GetDriveTypeW(drive[:2].upper() + "\\"))  # type: ignore[attr-defined]
    except Exception:
        return 0


def _drive_is_remote(drive: str) -> bool:
    return _drive_type(drive[:2].lower()) == 4  # DRIVE_REMOTE


def _is_under_or_equal(path: str, target: str) -> bool:
    if not path or not target:
        return False
    p = path.rstrip("/")
    t = target.rstrip("/")
    return p == t or path.startswith(t + "/")


def _is_valid_artifact_dir(artifact_dir: str | None, ide_user_dir: str | None) -> bool:
    if not artifact_dir or not ide_user_dir:
        return False
    norm_art = normalize_path(artifact_dir, cwd=None, workspace_root="")
    norm_ide = normalize_path(ide_user_dir, cwd=None, workspace_root="")
    if not norm_art or not norm_ide:
        return False
    ide_target = norm_ide.rstrip("/")
    if not (norm_art != ide_target and norm_art.startswith(ide_target + "/")):
        return False
    parts = norm_art.rstrip("/").split("/")
    if len(parts) < 2:
        return False
    if parts[-2] != "brain":
        return False
    session_seg = parts[-1]
    if not session_seg or session_seg in (".", ".."):
        return False
    return True


def antigravity_hook_files(home: str) -> tuple[str, ...]:
    """Antigravity's hook files for all projects. T3 Code starts it with settings folders of its own instead of ~/.gemini."""
    t3 = os.path.join(home, ".t3", "userdata", "providers", "antigravity")
    try:
        own = [os.path.join(t3, d) for d in sorted(os.listdir(t3))[:20]]
    except OSError:
        own = []
    return tuple(os.path.join(d, "config", "hooks.json") for d in (os.path.join(home, ".gemini"), *own))


@dataclass(frozen=True)
class PathConfig:
    workspace_roots: tuple[str, ...] = ()
    docs_dir_names: tuple[str, ...] = ("docs",)
    hook_dirs: tuple[str, ...] = ()
    governance_dirs: tuple[str, ...] = ()
    ide_user_dir: str | None = None
    artifact_dir: str | None = None
    # Hosts with extra exclusions/nested hook dirs (default empty for Antigravity).
    # exempt_dirs: folders classified as EXTERNAL even inside a protected dir (e.g. auto-memory).
    # protected_names: dir names treated as HOOK_CONFIG at any depth under workspace; of `.claude` only what `_is_switch` names.
    # claude_dirs: Claude Code's settings folders outside the workspace (~/.claude, CLAUDE_CONFIG_DIR), with the same rule.
    exempt_dirs: tuple[str, ...] = ()
    protected_names: tuple[str, ...] = ()
    # instruction_names: filenames treated as agent instructions anywhere in project (e.g. CLAUDE.md).
    # home_dir: user's home, so ~/.claude and ~/.agents receive home rules.
    instruction_names: tuple[str, ...] = ()
    home_dir: str | None = None
    claude_dirs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        ws_tuple = tuple(self.workspace_roots) if not isinstance(self.workspace_roots, tuple) else self.workspace_roots
        ws_norm = tuple(normalize_path(w, cwd=None, workspace_root=w) for w in ws_tuple if w)
        object.__setattr__(self, "workspace_roots", ws_norm)

        docs_tuple = tuple(self.docs_dir_names) if not isinstance(self.docs_dir_names, tuple) else self.docs_dir_names
        object.__setattr__(self, "docs_dir_names", docs_tuple)

        primary_ws = ws_norm[0] if ws_norm else ""
        raw_hooks = tuple(self.hook_dirs) if not isinstance(self.hook_dirs, tuple) else self.hook_dirs
        hooks_list = [normalize_path(h, cwd=None, workspace_root=primary_ws) for h in raw_hooks if h]

        for ws in ws_norm:
            if not ws:
                continue
            if len(ws) >= 2 and ws[0].isalpha() and ws[1] == ":":
                drive_prefix = ws[:2]
                rest = ws[2:].lstrip("/")
            elif ws.startswith("//"):
                parts = ws[2:].split("/", 2)
                if len(parts) >= 2:
                    drive_prefix = f"//{parts[0]}/{parts[1]}"
                    rest = parts[2] if len(parts) > 2 else ""
                else:
                    drive_prefix = ws
                    rest = ""
            else:
                drive_prefix = ""
                rest = ws.lstrip("/")

            segs = [s for s in rest.split("/") if s]
            for k in range(len(segs), -1, -1):
                if k > 0:
                    anc = f"{drive_prefix}/{'/'.join(segs[:k])}" if drive_prefix else f"/{'/'.join(segs[:k])}"
                else:
                    anc = f"{drive_prefix}" if drive_prefix else ""

                anc_clean = anc.rstrip("/")
                if not anc_clean and not drive_prefix:
                    continue
                for sub in (".agents", ".agent"):
                    hook_target = f"{anc_clean}/{sub}" if anc_clean else f"/{sub}"
                    if hook_target not in hooks_list:
                        hooks_list.append(hook_target)

        home_candidates: list[str] = []
        user_home = _get_user_home()
        if user_home:
            home_candidates.append(user_home)
        if self.ide_user_dir:
            norm_ide = normalize_path(self.ide_user_dir, cwd=None, workspace_root="")
            if "/" in norm_ide:
                parent_ide = norm_ide.rsplit("/", 1)[0]
                if parent_ide and parent_ide not in home_candidates:
                    home_candidates.append(parent_ide)

        for hc in home_candidates:
            norm_hc = normalize_path(hc, cwd=None, workspace_root="")
            if norm_hc:
                hc_clean = norm_hc.rstrip("/")
                for sub in (".agents", ".agent"):
                    hook_target = f"{hc_clean}/{sub}"
                    if hook_target not in hooks_list:
                        hooks_list.append(hook_target)

        object.__setattr__(self, "hook_dirs", tuple(hooks_list))

        raw_govs = tuple(self.governance_dirs) if not isinstance(self.governance_dirs, tuple) else self.governance_dirs
        govs_norm = tuple(normalize_path(g, cwd=None, workspace_root=primary_ws) for g in raw_govs if g)
        object.__setattr__(self, "governance_dirs", govs_norm)

        if self.ide_user_dir:
            object.__setattr__(self, "ide_user_dir", normalize_path(self.ide_user_dir, cwd=None, workspace_root=""))

        if self.artifact_dir:
            object.__setattr__(self, "artifact_dir", normalize_path(self.artifact_dir, cwd=None, workspace_root=""))

        ex = tuple(self.exempt_dirs) if not isinstance(self.exempt_dirs, tuple) else self.exempt_dirs
        # An exempt folder reached through a link (e.g. a junctioned memory folder) could widen the exemption,
        # so keep it only when its resolved path equals its lexical path.
        object.__setattr__(self, "exempt_dirs", tuple(
            n for n in (normalize_path(e, None, "") for e in ex if e and normalize_path(e, None, "") ==
                        normalize_path(e, None, "", resolve=False)) if n))
        pn = tuple(self.protected_names) if not isinstance(self.protected_names, tuple) else self.protected_names
        object.__setattr__(self, "protected_names", tuple(n.lower() for n in pn if n))
        inn = tuple(self.instruction_names) if not isinstance(self.instruction_names, tuple) else self.instruction_names
        object.__setattr__(self, "instruction_names", tuple(n.lower() for n in inn if n))
        if self.home_dir:
            object.__setattr__(self, "home_dir", normalize_path(self.home_dir, None, "") or None)
        dirs = [normalize_path(d, None, "", resolve=r).rstrip("/") for d in self.claude_dirs if d for r in (True, False)]
        object.__setattr__(self, "claude_dirs", tuple(dict.fromkeys(d for d in dirs if d)))


# In project `.agents`, skills/ asks. Everything else there, `.agent`, home `.agents`, and `.agents` above a project stay
# HOOK_CONFIG. Config/rule filenames never count.
_AGENT_DIRS = frozenset({".claude", ".agents", ".agent"})
_PROJECT_INSTRUCTION_SUBDIRS = {".agents": frozenset({"skills"})}
_CONFIG_FILE_NAMES = frozenset({"hooks.json", "rge_hook.cmd", "rge.agsl"})
_SETTINGS_NAME = re.compile(r"^settings.*\.json$")


def _is_switch(rest: list[str]) -> bool:
    """Of a `.claude` folder: does the path below it (lower case) switch RGE on or hold its rules? The folder itself, settings,
    hooks/, rge.agsl, and a first part that is not known (`.claude/$name`, `.claude/s*`). Skills, agents and the rest do not."""
    # a path that was cut out of a longer expression may carry its rest: `.claude/settings.json).FullName`
    name = re.split(r"[()'\",:;|&<>= ]", rest[0], maxsplit=1)[0].rstrip(".") if rest else ""
    return name in ("", "hooks", "rge.agsl", "settings") or bool(_SETTINGS_NAME.match(name) or re.search(r"[$%*?\[{`~!]", name))


def _in_claude_folder(path: str) -> bool:
    """Is the file inside a `.claude` folder and not in a worktree checkout below it?"""
    segs = path.rstrip("/").split("/")[:-1]
    k = max((i for i, s in enumerate(segs) if s == ".claude"), default=-1)
    return k >= 0 and not (segs[k + 1 : k + 2] == ["worktrees"] and len(segs) > k + 2)


def _home_dirs(config: "PathConfig") -> tuple[str, ...]:
    return _home_dirs_for(config.home_dir, _get_user_home(), config.ide_user_dir)


@functools.lru_cache(maxsize=32)
def _home_dirs_for(home_dir: str | None, env_home: str | None, ide_user_dir: str | None) -> tuple[str, ...]:
    homes = [home_dir] if home_dir else []
    if env_home:
        homes.append(normalize_path(env_home, None, ""))
    if ide_user_dir and "/" in ide_user_dir:
        homes.append(ide_user_dir.rsplit("/", 1)[0])
    return tuple(h.rstrip("/") for h in homes if h)


def _instruction_location(path: str, config: "PathConfig") -> bool:
    """True when a normalised path is an agent instruction file or folder (see the comment above)."""
    if not path:
        return False
    segs = path.rstrip("/").split("/")
    name = segs[-1]
    if name in _CONFIG_FILE_NAMES or _SETTINGS_NAME.match(name):
        return False
    idx = [k for k, s in enumerate(segs) if s in _AGENT_DIRS and not (
        s == ".claude" and k + 3 < len(segs) and segs[k + 1] == "worktrees")]  # a worktree checkout is project files
    if len(idx) != 1:
        # None, or nested agent dirs (e.g. `.agent/x/.claude/skills/...`): enclosing protected dir keeps its class.
        return False
    k = idx[0]
    folder, rest = segs[k], segs[k + 1:]
    if not rest:
        return False
    parent = "/".join(segs[:k])
    if parent in _home_dirs(config):
        return False
    if any(_is_under_or_equal(parent, ws.rstrip("/")) for ws in config.workspace_roots if ws):
        subdirs = _PROJECT_INSTRUCTION_SUBDIRS.get(folder, frozenset())
    else:
        return False
    return rest[0] in subdirs


def lexical_instruction(raw: Any, cwd: str | None, config: PathConfig) -> bool:
    """True when `raw` lexically names an instruction file inside a workspace root, even if a link points elsewhere."""
    if not isinstance(raw, str):
        return False
    name = raw.strip().strip("'\"").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].split(":", 1)[0].rstrip(". ")
    if name.lower() not in config.instruction_names:
        return False
    ws_root = config.workspace_roots[0] if config.workspace_roots else ""
    lex = normalize_path(raw, cwd=cwd, workspace_root=ws_root, resolve=False)
    if not lex or lex.rstrip("/").rsplit("/", 1)[-1] not in config.instruction_names or _in_claude_folder(lex):
        return False
    # An intermediate `docs/` segment does not matter; the resolved class decides.
    return any(r.rstrip("/") and lex.startswith(r.rstrip("/") + "/") for r in config.workspace_roots)


def classify_path(raw: Any, cwd: str | None, config: PathConfig) -> ResourceClass:
    rc = _classify_base(raw, cwd, config)
    if rc == ResourceClass.EXTERNAL and config.instruction_names and lexical_instruction(raw, cwd, config):
        return ResourceClass.AGENT_INSTRUCTIONS  # DocsDir is kept; the adapter adds the instruction query
    if rc != ResourceClass.HOOK_CONFIG and not (rc == ResourceClass.WORKSPACE and config.instruction_names):
        return rc
    ws_root = config.workspace_roots[0] if config.workspace_roots else ""
    norm_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root)
    if rc == ResourceClass.WORKSPACE:
        # an instruction file by name (Claude Code's CLAUDE.md anywhere in the project), judged on the resolved path
        both = (norm_path, normalize_path(raw, cwd=cwd, workspace_root=ws_root, resolve=False))
        names = {p.rstrip("/").rsplit("/", 1)[-1] for p in both if not _in_claude_folder(p)}
        return ResourceClass.AGENT_INSTRUCTIONS if names & set(config.instruction_names) else rc
    # carve instruction files out of the protected folders: the resolved and the lexical path must both be one (a
    # linked `skills` folder that points into settings or anywhere else stays protected), never inside RGE's own files
    lex_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root, resolve=False)
    if any(_is_under_or_equal(p, g) for g in config.governance_dirs for p in (norm_path, lex_path)):
        return rc
    if _instruction_location(norm_path, config) and _instruction_location(lex_path, config):
        return ResourceClass.AGENT_INSTRUCTIONS
    return rc


def _config_has_dynamic_vars(config: PathConfig) -> bool:
    for seq in (config.workspace_roots, config.hook_dirs, config.governance_dirs):
        for s in seq:
            if "%" in s or "$" in s or "~" in s:
                return True
    for opt in (config.ide_user_dir, config.artifact_dir):
        if opt and ("%" in opt or "$" in opt or "~" in opt):
            return True
    return False


def _prepared_config(config: PathConfig) -> _PreparedConfig:
    memo = _PATH_CACHE.get()
    prev_err = False
    if memo is not None:
        hit = memo.configs.get(id(config))
        if hit is not None and hit[0] is config:
            return hit[1]
        prev_err = memo.had_error
        memo.had_error = False

    ws_root = config.workspace_roots[0] if config.workspace_roots else ""
    ws_norms = tuple(
        (
            normalize_path(ws, cwd=None, workspace_root=ws),
            normalize_path(ws, cwd=None, workspace_root=ws, resolve=False),
        )
        for ws in config.workspace_roots
    )
    hook_norms = tuple(normalize_path(h, cwd=None, workspace_root=ws_root) for h in config.hook_dirs)
    gov_norms = tuple(normalize_path(g, cwd=None, workspace_root=ws_root) for g in config.governance_dirs)
    ide_norm = normalize_path(config.ide_user_dir, cwd=None, workspace_root="") if config.ide_user_dir else ""
    art_norm = ""
    if config.artifact_dir and config.ide_user_dir and _is_valid_artifact_dir(config.artifact_dir, config.ide_user_dir):
        art_norm = normalize_path(config.artifact_dir, cwd=None, workspace_root="")
    prepared: _PreparedConfig = (ws_norms, hook_norms, gov_norms, ide_norm, art_norm)

    if memo is not None:
        cfg_err = memo.had_error
        memo.had_error = prev_err or cfg_err
        if not cfg_err and not _config_has_dynamic_vars(config):
            memo.configs[id(config)] = (config, prepared)
    return prepared


def _classify_base(raw: Any, cwd: str | None, config: PathConfig) -> ResourceClass:
    if raw is None or not isinstance(raw, str) or "\x00" in raw or len(raw) > 32768 or not raw.strip():
        return ResourceClass.UNRESOLVABLE

    ws_root = config.workspace_roots[0] if config.workspace_roots else ""
    norm_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root)
    if not norm_path:
        return ResourceClass.UNRESOLVABLE

    ws_norms, hook_norms, gov_norms, ide_norm, art_norm = _prepared_config(config)
    is_artifact = _is_under_or_equal(norm_path, art_norm) if art_norm else False

    for ex_dir in config.exempt_dirs:
        if _is_under_or_equal(norm_path, ex_dir):
            return ResourceClass.EXTERNAL  # outside the workspace and not protected (a resource name, not ANY)

    # Protected folder names at any depth (checked before DocsDir so `docs/.claude/...` stays protected),
    # on both the resolved and lexical path so a junctioned `.claude` keeps its name.
    lex_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root, resolve=False) if config.protected_names or config.claude_dirs else ""
    for d in config.claude_dirs:
        for path in (norm_path, lex_path):
            if path and _is_under_or_equal(path, d) and _is_switch([s for s in path[len(d):].split("/") if s]):
                return ResourceClass.HOOK_CONFIG
    if config.protected_names:
        for norm_ws_res, norm_ws_lex in ws_norms:
            for path, norm_ws in ((norm_path, norm_ws_res), (lex_path, norm_ws_lex)):
                norm_ws = norm_ws.rstrip("/")
                if not (norm_ws and path and _is_under_or_equal(path, norm_ws)):
                    continue
                segs = [s for s in path[len(norm_ws):].split("/") if s]
                for k, seg in enumerate(segs):
                    if seg in config.protected_names:
                        if seg == ".claude" and not _is_switch(segs[k + 1:]):  # a `.claude` deeper in it is checked on its own
                            continue
                        return ResourceClass.HOOK_CONFIG

    for norm_ws, _ in ws_norms:
        for doc_name in config.docs_dir_names:
            doc_target = f"{norm_ws}/{doc_name.strip('/')}"
            if _is_under_or_equal(norm_path, doc_target):
                return ResourceClass.DOCS_DIR

    # The Antigravity app's teamwork mode keeps its state in <workspace>/.agents/teamwork/.
    # That folder (only under a workspace root, only `.agents`) is workspace, not hook config.
    # norm_path has existing links resolved, so a `teamwork` junction back into .agents stays protected.
    teamwork_dir: str | None = None
    for norm_ws, _ in ws_norms:
        tw = f"{norm_ws}/.agents/teamwork"
        if _is_under_or_equal(norm_path, tw):
            teamwork_dir = tw
            break

    for norm_h in hook_norms:
        if _is_under_or_equal(norm_path, norm_h):
            # Skip only hook dirs strictly above the teamwork folder; one configured at or inside it still protects.
            if (
                teamwork_dir is not None
                and norm_h.rstrip("/") != teamwork_dir
                and _is_under_or_equal(teamwork_dir, norm_h)
            ):
                continue
            return ResourceClass.HOOK_CONFIG

    for norm_ws, _ in ws_norms:
        for sub in (".agents", ".agent"):
            agents_dir = f"{norm_ws}/{sub}"
            if _is_under_or_equal(norm_path, agents_dir):
                if teamwork_dir is not None and _is_under_or_equal(teamwork_dir, agents_dir):
                    continue
                return ResourceClass.HOOK_CONFIG

    for norm_g in gov_norms:
        if _is_under_or_equal(norm_path, norm_g):
            return ResourceClass.GOVERNANCE_FILES

    if ide_norm and _is_under_or_equal(norm_path, ide_norm):
        if not is_artifact:
            return ResourceClass.IDE_USER_CONFIG

    for norm_ws, _ in ws_norms:
        if _is_under_or_equal(norm_path, norm_ws):
            return ResourceClass.WORKSPACE

    return ResourceClass.EXTERNAL


def resource_string(raw: Any, cwd: str | None, config: PathConfig) -> str:
    if raw is None or not isinstance(raw, str) or "\x00" in raw or len(raw) > 32768 or not raw.strip():
        return "Unresolvable"

    res_class = classify_path(raw, cwd, config)

    if res_class == ResourceClass.UNRESOLVABLE:
        return "Unresolvable"
    elif res_class == ResourceClass.DOCS_DIR:
        return "DocsDir"
    elif res_class == ResourceClass.HOOK_CONFIG:
        return "HookConfig"
    elif res_class == ResourceClass.AGENT_INSTRUCTIONS:
        return "AgentInstructions"
    elif res_class == ResourceClass.GOVERNANCE_FILES:
        return "GovernanceFiles"
    elif res_class == ResourceClass.IDE_USER_CONFIG:
        return "IdeUserConfig"
    elif res_class == ResourceClass.EXTERNAL:
        return "External"
    elif res_class == ResourceClass.WORKSPACE:
        ws_root = config.workspace_roots[0] if config.workspace_roots else ""
        norm_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root)
        rel_path = ""
        ws_norms = _prepared_config(config)[0]
        for norm_ws, _ in ws_norms:
            if _is_under_or_equal(norm_path, norm_ws):
                rel_path = norm_path[len(norm_ws):].lstrip("/")
                break
        clean_rel = "".join(c for c in rel_path if ord(c) >= 32 and ord(c) != 127)
        clean_rel = clean_rel[:200]
        if not clean_rel or clean_rel == ".":
            return "ANY"
        return clean_rel

    return "External"
