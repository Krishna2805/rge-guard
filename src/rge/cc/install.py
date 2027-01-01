"""Register, remove, and inspect the Claude Code hook in settings files.

Registers python.exe directly via exec form (`-I -X utf8 -c <bootstrap>`) with matcher `*` and short timeout;
merges into existing settings, backs up replaced files to `~/.rge/backups`, and writes atomically.
Handlers are identified by `MARKER` in args rather than interpreter path so re-runs repair stale paths.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, TextIO

import rge

__all__ = ["BOOTSTRAP", "MARKER", "SettingsChanged", "SettingsError", "hook_handler", "install", "is_rge_handler",
           "save_backup", "self_test", "settings_path", "status", "uninstall", "write_settings"]

# Frozen: registered entries carry this text. Change it only together with MARKER (a new registration id).
BOOTSTRAP = (
    "import os, sys\n"
    "try:\n"
    "    out = sys.stdout\n"
    "    sys.stdout = open(os.devnull, 'w')\n"
    "    sys.path.insert(0, sys.argv[1])\n"
    "    from rge.cc.hook import entry\n"
    "    sys.stdout = out\n"
    "    entry(sys.argv[2:])\n"
    "except BaseException:\n"
    "    if sys.argv[-2:] == ['--mode', 'enforce']:\n"  # enforce mode never fails open silently
    "        try:\n"
    "            sys.__stdout__.write('{\"hookSpecificOutput\": {\"hookEventName\": \"PreToolUse\", '\n"
    "                                 '\"permissionDecision\": \"ask\", \"permissionDecisionReason\": '\n"
    "                                 '\"RGE could not start; approve only if you expected this call.\"}}')\n"
    "        except BaseException:\n"
    "            pass\n"
    "sys.exit(0)\n"
)
MARKER = "rge.cc.pretool.v1"
TIMEOUT = 10
MAX_TIMEOUT = 60
SCOPES = ("local", "project", "user")


class SettingsError(Exception):
    """The settings file cannot be edited safely (it is left untouched)."""


class SettingsChanged(SettingsError):
    """The settings file changed between reading and writing."""


def hook_handler(python_exe: str, pkg_parent: str, mode: str = "log-only", timeout: int = TIMEOUT) -> dict[str, Any]:
    return {
        "type": "command",
        "command": python_exe,
        "args": ["-I", "-X", "utf8", "-c", BOOTSTRAP, pkg_parent, "--registration-id", MARKER, "--mode", mode],
        "timeout": timeout,
    }


def is_rge_handler(h: Any) -> bool:
    """True if `h` is an RGE handler (`-c` with the RGE bootstrap and `--registration-id <MARKER>`)."""
    if not isinstance(h, dict) or h.get("type") != "command" or not isinstance(h.get("args"), list):
        return False
    args = h["args"]
    if "-c" not in args:
        return False
    k = args.index("-c")
    code = args[k + 1] if k + 1 < len(args) else None
    if not (isinstance(code, str) and "from rge.cc.hook import entry" in code):
        return False
    return any(args[i] == "--registration-id" and args[i + 1] == MARKER for i in range(len(args) - 1))


def _pkg_of(h: dict[str, Any]) -> str | None:
    args = h.get("args") or []
    k = args.index("-c") if "-c" in args else -1
    return args[k + 2] if 0 <= k and k + 2 < len(args) and isinstance(args[k + 2], str) else None


def _mode_of(h: dict[str, Any]) -> str:
    args = h.get("args") or []
    for i, a in enumerate(args[:-1]):
        if a == "--mode" and isinstance(args[i + 1], str):
            return args[i + 1]
    return "log-only"


def settings_path(scope: str, project_dir: str, home: str) -> Path:
    if scope == "user":  # Claude Code reads its user settings from CLAUDE_CONFIG_DIR when that is set
        return Path(os.environ.get("CLAUDE_CONFIG_DIR", "").strip() or Path(home) / ".claude") / "settings.json"
    name = "settings.local.json" if scope == "local" else "settings.json"
    return Path(project_dir) / ".claude" / name


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    dup = {k for k in keys if keys.count(k) > 1}
    if dup:
        raise SettingsError(f"duplicate key(s) {sorted(dup)}")
    return dict(pairs)


def _reject_constant(name: str) -> Any:
    raise SettingsError(f"non-standard JSON value {name}")


def _finite(text: str) -> float:
    v = float(text)
    if v in (float("inf"), float("-inf")):
        raise SettingsError(f"number {text} is out of range")
    return v


def load_settings(path: Path) -> tuple[dict[str, Any], bytes | None]:
    """(settings, original bytes or None when the file does not exist). Raises SettingsError on anything unsafe."""
    try:
        if not path.exists():
            return {}, None
        raw = path.read_bytes()
    except OSError as exc:  # a locked or unreadable file is refused like a malformed one
        raise SettingsError(f"{path} cannot be read ({exc.__class__.__name__})") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SettingsError(f"{path} is not UTF-8") from exc
    if not text.strip():
        return {}, raw
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant, parse_float=_finite)
    except SettingsError as exc:
        raise SettingsError(f"{path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SettingsError(f"{path} is not valid JSON ({exc.msg}, line {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise SettingsError(f"{path} does not hold a JSON object")
    hooks = data.get("hooks", {})
    if not isinstance(hooks, dict):
        raise SettingsError(f"{path}: \"hooks\" is not an object")
    groups = hooks.get("PreToolUse", [])
    if not isinstance(groups, list):
        raise SettingsError(f"{path}: \"hooks.PreToolUse\" is not a list")
    for g in groups:
        if not isinstance(g, dict) or not isinstance(g.get("hooks", []), list) or \
                not all(isinstance(h, dict) for h in g.get("hooks", [])) or \
                not isinstance(g.get("matcher", ""), str):
            raise SettingsError(f"{path}: a PreToolUse entry is not {{\"matcher\": ..., \"hooks\": [{{...}}]}}")
    return data, raw


def _without_rge(data: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], int | None]:
    """(copy without RGE handlers, removed handlers, index of the first group that held one). Groups emptied by the
    removal are dropped; then an empty PreToolUse list and an empty hooks object."""
    new = copy.deepcopy(data)
    hooks = new.get("hooks")
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse"), list):
        return new, [], None
    removed: list[dict[str, Any]] = []
    first: int | None = None
    kept_groups = []
    for g in hooks["PreToolUse"]:
        hs = g.get("hooks", [])
        mine = [h for h in hs if is_rge_handler(h)]
        if mine:
            removed.extend(mine)
            if first is None:
                first = len(kept_groups)
            rest = [h for h in hs if not is_rge_handler(h)]
            if not rest:
                continue
            g = dict(g, hooks=rest)
        kept_groups.append(g)
    if removed:
        hooks["PreToolUse"] = kept_groups
        if not kept_groups:
            del hooks["PreToolUse"]
        if not hooks:
            del new["hooks"]
    return new, removed, first


def _catch_all(g: dict[str, Any]) -> bool:
    return g.get("matcher") in (None, "", "*")


def _with_rge(data: dict[str, Any], handler: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of `data` with one RGE handler in a catch-all (`*`) group, keeping user timeout if valid."""
    new = copy.deepcopy(data)
    groups = new.setdefault("hooks", {}).setdefault("PreToolUse", [])
    old = [h for g in groups for h in g.get("hooks", []) if is_rge_handler(h)]
    t = old[0].get("timeout") if old else None
    if isinstance(t, (int, float)) and not isinstance(t, bool) and 1 <= t <= MAX_TIMEOUT:
        handler = dict(handler, timeout=t)  # keep user timeout within bounds (no unbounded wait)
    target = next((i for i, g in enumerate(groups) if _catch_all(g) and any(is_rge_handler(h) for h in g.get("hooks", []))),
                  None)
    placed = False
    kept = []
    for i, g in enumerate(groups):
        hs = g.get("hooks", [])
        if not any(is_rge_handler(h) for h in hs):
            kept.append(g)
            continue
        rest = []
        for h in hs:
            if not is_rge_handler(h):
                rest.append(h)
            elif i == target and not placed:
                rest.append(handler)
                placed = True
        if rest:
            kept.append(dict(g, hooks=rest))
    if not placed:
        kept.append({"matcher": "*", "hooks": [handler]})
    new["hooks"]["PreToolUse"] = kept
    return new


def _dump(data: dict[str, Any]) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def save_backup(path: Path, original: bytes, backup_dir: Path, label: str = "") -> Path:
    """Save `original` under <backup_dir> using exclusive creation; removes any partial file on error."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    n = 0
    while True:
        backup = backup_dir / f"{stamp}-{label or 'settings'}-{n}-{path.name}" if n else \
            backup_dir / f"{stamp}-{label or 'settings'}-{path.name}"
        try:
            f = open(backup, "xb")
        except FileExistsError:
            n += 1
            continue
        try:
            with f:
                f.write(original)
        except BaseException:
            try:
                backup.unlink()
            except OSError:
                pass
            raise
        return backup


def write_settings(path: Path, data: dict[str, Any], original: bytes | None, backup_dir: Path, label: str = "",
                   before_replace: Callable[[], None] | None = None) -> Path | None:
    """Back up `original` and atomically replace `path` with `data`; returns backup path or None for a new file.

    Serializes before touching disk, uses exclusive temp/backup creation, cleans up temp files on error, and
    re-checks `path` bytes and `before_replace` before replacing so concurrent edits are not overwritten.
    """
    try:
        content = _dump(data)
    except (UnicodeEncodeError, ValueError) as exc:
        raise SettingsError(f"{path}: the settings cannot be written back as UTF-8 JSON ({exc.__class__.__name__})") from exc

    def unchanged() -> None:
        if before_replace is not None:  # caller's own identity checks (folder, link)
            before_replace()
        current = path.read_bytes() if path.exists() else None
        if current != original:
            raise SettingsChanged(f"{path} changed while RGE was editing it; nothing written, run the command again")
    unchanged()
    backup = save_backup(path, original, backup_dir, label) if original is not None else None
    if before_replace is not None:  # re-check before creating temp file next to target
        before_replace()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.rge-tmp-{os.getpid()}-{os.urandom(4).hex()}")
    f = open(tmp, "xb")
    try:
        with f:
            f.write(content)
        unchanged()
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return backup


def self_test(handler: dict[str, Any], timeout: float = 60) -> tuple[bool, str]:
    """Run the registered command exactly as Claude Code would, with a synthetic Read call and a throw-away home, and
    check: exit 0, nothing on stdout, and one log record."""
    with tempfile.TemporaryDirectory(prefix="rge-selftest-") as tmp:
        home = Path(tmp) / "home"
        home.mkdir()
        env = dict(os.environ, USERPROFILE=str(home), HOME=str(home), CLAUDE_PROJECT_DIR=tmp)
        payload = {"session_id": "rge-self-test", "tool_use_id": "rge-self-test", "cwd": tmp,
                   "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "README.md"}}
        t0 = time.perf_counter()
        try:
            r = subprocess.run([handler["command"], *handler["args"]], input=json.dumps(payload).encode("utf-8"),
                               capture_output=True, env=env, cwd=tmp, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"could not run the hook command: {exc.__class__.__name__}: {exc}"
        ms = (time.perf_counter() - t0) * 1000
        _LAST_MS[0] = ms
        if r.returncode != 0 or r.stdout:
            return False, f"exit {r.returncode}, stdout {r.stdout[:200]!r} (expected exit 0 and no output)"
        logs = sorted((home / ".rge" / "logs" / "claude-code").glob("*.jsonl"))
        lines = [ln for f in logs for ln in f.read_text(encoding="utf-8", errors="replace").splitlines()]
        recs = []
        for ln in lines:
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("tool_use_id") == "rge-self-test":
                recs.append(rec)
        if len(recs) != 1:
            what = "no log record written" if not recs else f"{len(recs)} log records instead of one"
            return False, f"{what} (the hook ran in {ms:.0f} ms but RGE did not log correctly)"
        return True, f"exit 0, silent, logged ({ms:.0f} ms; decision {recs[0].get('decision')})"


_LAST_MS = [0.0]


def _run_self_test_timed(handler: dict[str, Any]) -> tuple[bool, str, float]:
    _LAST_MS[0] = 0.0
    ok, detail = self_test(handler)
    return ok, detail, _LAST_MS[0]


def _defaults(home: str | None, python_exe: str | None, pkg_parent: str | None) -> tuple[str, str, str]:
    home = home or os.path.expanduser("~")
    python_exe = python_exe or os.path.abspath(sys.executable)
    pkg_parent = pkg_parent or str(Path(rge.__file__).resolve().parent.parent)
    return home, python_exe, pkg_parent


def _entries(project_dir: str, home: str, skip: tuple[str, ...]) -> list[tuple[str, Path, str]]:
    """(scope, file, mode) of every RGE entry outside the scopes in ``skip``."""
    out = []
    seen = {os.path.realpath(settings_path(sc, project_dir, home)) for sc in skip}
    for sc in ("local", "user", "project"):  # in the home folder, project and user scope are one file
        path = settings_path(sc, project_dir, home)
        if os.path.realpath(path) in seen:
            continue
        seen.add(os.path.realpath(path))
        try:
            handlers = [] if sc in skip else _without_rge(load_settings(path)[0])[1]
        except SettingsError:
            continue
        out += [(sc, path, _mode_of(h)) for h in handlers]
    return out


def _disabled_note(project_dir: str, home: str) -> list[str]:
    """Claude Code runs no hooks at all with `disableAllHooks`; the most specific file that has the key counts."""
    for sc in ("local", "project", "user"):
        path = settings_path(sc, project_dir, home)
        try:
            data = load_settings(path)[0]
        except SettingsError:
            continue
        if "disableAllHooks" in data:
            return [f"Warning: {path} sets \"disableAllHooks\": true. Claude Code then runs no hooks, so RGE checks "
                    "nothing until you remove that line."] if data["disableAllHooks"] is True else []
    return []


def _antigravity_entry(project_dir: str) -> bool:
    try:
        data = json.loads((Path(project_dir) / ".agents" / "hooks.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and "rge" in data


def _write_failed(exc: Exception, path: Path) -> str:
    if isinstance(exc, PermissionError):
        return f"Error: {path} is read-only or open in another program. Nothing was changed."
    return f"Error: {exc}"


def _to_type(command: str, project_dir: str, scope: str, option: str = "") -> str:
    """The command that changes this entry, from whatever folder it is typed in."""
    where = "" if scope == "user" else f' "{os.path.abspath(project_dir)}"'
    return f"`rge cc {command}{where}{option}" + ("`" if scope == "local" else f" --scope {scope}`")


def _rules_line(project_dir: str, scope: str) -> str:
    own = Path(os.path.abspath(project_dir)) / ".claude" / "rge.agsl"
    return f"Rules: {own}. " if scope != "user" and own.is_file() else "Rules: the bundled default, or <project>/.claude/rge.agsl if you create one. "


def install(
    *,
    scope: str = "local",
    project_dir: str = ".",
    home: str | None = None,
    python_exe: str | None = None,
    pkg_parent: str | None = None,
    mode: str | None = None,
    dry_run: bool = False,
    self_test: bool = True,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
) -> int:
    home, python_exe, pkg_parent = _defaults(home, python_exe, pkg_parent)
    if scope not in SCOPES:
        print(f"Error: unknown scope {scope!r} (use {', '.join(SCOPES)})", file=err)
        return 2
    if scope != "user" and not Path(project_dir).is_dir():
        print(f"Error: project folder not found: {project_dir}", file=err)
        return 1
    lexical = Path(os.path.abspath(settings_path(scope, project_dir, home)))
    path = Path(os.path.realpath(lexical)) if lexical.parent.exists() else lexical
    if os.path.normcase(str(path)) != os.path.normcase(os.path.abspath(lexical)):
        print(f"Note: {lexical} is a link to {path}; that file is the one edited.", file=out)
    try:
        data, original = load_settings(path)
    except SettingsError as exc:
        print(f"Error: {exc}. Nothing was changed; fix or move the file and run again.", file=err)
        return 1
    _, existing, _ = _without_rge(data)
    keep_mode = mode or (_mode_of(existing[0]) if existing else "enforce")
    # entries in multiple files run once per distinct entry
    others = _entries(project_dir, home, (scope,))
    for other, op, other_mode in others:
        print(f"Note: RGE is also registered in {op} ({other} scope, {other_mode}); Claude Code runs identical entries "
              "once, different ones once each.", file=out)
    enforcing = [x for x in others if x[2] == "enforce"]
    handler = hook_handler(python_exe, pkg_parent, keep_mode)
    new = _with_rge(data, handler)
    if "windowsapps" in python_exe.lower():
        print("Warning: this Python is a Microsoft Store app alias; Claude Code may not be able to start it. "
              "Install RGE into a normal Python or a venv.", file=err)
    rule_warnings = rules_report(project_dir)[1]
    if dry_run:
        print(f"Would write {path} ({scope} scope, {keep_mode}); its hooks.PreToolUse would be:", file=out)
        print(json.dumps(new.get("hooks", {}).get("PreToolUse", []), indent=2, ensure_ascii=False), file=out)
        for line in rule_warnings:
            print(line, file=out)
        return 0
    if new == data and original is not None:
        print(f"RGE hook already installed in {path} ({scope} scope, {keep_mode}).", file=out)
        for line in rule_warnings:  # repeat install warns too
            print(line, file=out)
    else:
        try:
            backup = write_settings(path, new, original, Path(home) / ".rge" / "backups", scope)
        except (SettingsError, OSError) as exc:
            print(_write_failed(exc, path), file=err)
            return 1
        print(f"Installed the RGE hook ({keep_mode}) in {path} ({scope} scope).", file=out)
        for line in rule_warnings:
            print(line, file=out)
        if backup is not None:
            print(f"Previous file saved as {backup}.", file=out)
        if scope == "local" and original is None:
            print("Note: Claude Code git-ignores settings.local.json only when it creates the file itself. Add "
                  "`.claude/settings.local.json` to your .gitignore (it holds this machine's Python path).", file=out)
    logs = Path(home) / ".rge" / "logs" / "claude-code"
    if keep_mode == "enforce":
        print(f"Enforce mode: a deny rule blocks the call and an escalate rule shows Claude Code's approval prompt; "
              f"every decision is also logged to {logs}. To record without blocking: {_to_type('install', project_dir, scope, ' --log-only')}. "
              f"{_rules_line(project_dir, scope)}"
              "Claude Code reloads settings by itself.", file=out)
    else:
        state = "this entry only records" if enforcing else "nothing is blocked"
        print(f"Decisions are logged to {logs}; {state} (log-only; `--enforce` turns blocking on). "
              f"{_rules_line(project_dir, scope)}"
              "Claude Code reloads settings by itself.", file=out)
        for other, op, _ in enforcing:
            print(f"RGE still enforces through {op}: calls are blocked and asked about. To stop that: "
                  f"{_to_type('install', project_dir, other, ' --log-only')}.", file=out)
    for line in _disabled_note(project_dir, home):
        print(line, file=out)
    if scope == "user":
        print("This covers Claude Code only. Antigravity is not protected by it; if you use it too, run `rge init` in each project.", file=out)
    elif not _antigravity_entry(project_dir):
        print("This covers Claude Code only. Antigravity is not protected in this project yet; if you use it too, run: "
              f'rge init "{os.path.abspath(project_dir)}"', file=out)
    if self_test:
        ok, detail, ms = _run_self_test_timed(handler)
        print(f"Self-test: {'passed' if ok else 'FAILED'}: {detail} (with the bundled rules, in a temporary folder)", file=out if ok else err)
        if not ok:
            print(f"The entry was written but does not work; remove it with {_to_type('uninstall', project_dir, scope)} or fix"
                  " the Python path and run install again.",
                  file=err)
            return 1
        limit = handler.get("timeout", TIMEOUT)
        if isinstance(limit, (int, float)) and ms > 0.8 * limit * 1000:
            print(f"Warning: the hook took {ms:.0f} ms, close to its {limit} s timeout; Claude Code may run a call "
                  "without RGE's answer. Raise \"timeout\" in the settings entry if this repeats.", file=err)
    return 0


def uninstall(
    *,
    scope: str = "local",
    project_dir: str = ".",
    home: str | None = None,
    dry_run: bool = False,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
) -> int:
    home = home or os.path.expanduser("~")
    scopes = SCOPES if scope == "all" else (scope,)
    if any(s not in SCOPES for s in scopes):
        print(f"Error: unknown scope {scope!r} (use {', '.join(SCOPES)} or all)", file=err)
        return 2
    if scope != "user" and not Path(project_dir).is_dir():
        print(f"Error: project folder not found: {project_dir}", file=err)
        return 1
    rc = 0
    for sc in scopes:
        path = settings_path(sc, project_dir, home)
        path = Path(os.path.realpath(path)) if path.exists() else path
        try:
            data, original = load_settings(path)
        except SettingsError as exc:
            print(f"Error: {exc}. Nothing was changed.", file=err)
            rc = 1
            continue
        new, removed, _ = _without_rge(data)
        if not removed:
            print(f"No RGE entry found in {path}.", file=out)
            continue
        if dry_run:
            print(f"Would remove {len(removed)} RGE hook entr{'y' if len(removed) == 1 else 'ies'} from {path}.", file=out)
            continue
        try:
            backup = write_settings(path, new, original, Path(home) / ".rge" / "backups", sc)
        except (SettingsError, OSError) as exc:
            print(_write_failed(exc, path), file=err)
            rc = 1
            continue
        print(f"Removed {len(removed)} RGE hook entr{'y' if len(removed) == 1 else 'ies'} from {path} "
              f"(previous file saved as {backup}).", file=out)
    for sc, path, mode in _entries(project_dir, home, scopes):
        print(f"Note: RGE is still registered in {path} ({sc} scope, {mode}) and keeps running. To remove it: "
              f"{_to_type('uninstall', project_dir, sc)}.", file=out)
    if rc:
        return rc
    print(f"Kept: logs in {Path(home) / '.rge' / 'logs' / 'claude-code'}, any .claude/rge.agsl, and the package.", file=out)
    return rc


CC_PRINCIPALS = ("ClaudeCodeAgent",)
STARTER_HEADER = (
    "# Starter copy of RGE's bundled Claude Code rules, written by `rge cc rules` (RGE {version}).\n"
    "# This file replaces the bundled rules for this project: a rule deleted here no longer applies, and new rules\n"
    "# in later RGE versions are not added here. `rge cc status` warns when a default has no rule in this file.\n"
    "# Rule language: docs/AGSL_REFERENCE.md in the RGE repository.\n"
    "#\n"
)


_RENAME_IS_EXCLUSIVE = os.name == "nt"  # Windows: os.rename fails when the destination exists


def _bundled_path() -> Path:
    from rge.cc.hook import BUNDLED_POLICY
    return BUNDLED_POLICY


def _bundled_text() -> str:
    from rge.cc.hook import BUNDLED_POLICY
    return BUNDLED_POLICY.read_text(encoding="utf-8")


def rules_report(project_dir: str) -> tuple[list[str], list[str]]:
    """Return (info lines, warning lines) about the rule file the hook uses for `project_dir`."""
    from rge.agsl.coverage import QUALIFIER, describe, missing_defaults
    from rge.agsl.parser import AGSLParseError, AGSLSemanticError, parse_policy
    from rge.agy.hook import builtin_escalation, policy_support
    from rge.cc.hook import BUNDLED_POLICY

    path = Path(project_dir) / ".claude" / "rge.agsl"
    if not path.is_file():
        return [f"Rules: bundled ({BUNDLED_POLICY})."], []
    try:
        custom = parse_policy(path.read_text(encoding="utf-8-sig"))
    except (AGSLParseError, AGSLSemanticError, OSError, UnicodeDecodeError) as exc:
        return [f"Rules: {path} (replaces the bundled rules)."], [
            f"Warning: {path} is invalid ({exc}); the hook records not_evaluated for every call (log-only) or "
            "asks about every call (enforce). `rge validate` shows the error."]
    info = [f"Rules: {path} (replaces the bundled rules; {len(custom)} rule(s))."]
    support = policy_support(custom)
    if support.errors:  # the hook does not evaluate an unsupported file
        return info, [f"Warning: {path} cannot be used by the hook: {'; '.join(support.errors)}. The hook records "
                      "not_evaluated for every call (log-only) or asks about every call (enforce)."]
    missing = missing_defaults(custom, parse_policy(_bundled_text()), CC_PRINCIPALS)
    if not missing:
        return info, []
    names = "; ".join(describe(r, builtin_escalation) for r in missing)
    proj = os.path.abspath(project_dir)
    return info, [f"Warning: {path} has no rule for {len(missing)} of the bundled defaults. {QUALIFIER[0].upper()}"
                  f"{QUALIFIER[1:]} (in log-only mode RGE only records the decision): {names}. `rge cc rules \"{proj}\" --force` writes a fresh copy of the defaults (the "
                  f"current file is saved next to it), or copy the lines from {BUNDLED_POLICY}."]


def _backup_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _reserve_backup(path: Path, data: bytes) -> Path:
    """Write `data` to a new exclusively-created backup next to `path` (never overwrites or follows a link)."""
    stamp = _backup_stamp()
    for n in range(1, 1000):
        cand = path.with_name(f"{path.name}.bak-{stamp}" + (f"-{n}" if n > 1 else ""))
        try:
            with open(cand, "xb") as fh:
                fh.write(data)
            return cand
        except FileExistsError:
            continue
    raise OSError(f"no free backup name next to {path}")


def write_starter_rules(
    *,
    project_dir: str = ".",
    force: bool = False,
    dry_run: bool = False,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
) -> int:
    """`rge cc rules`: write <project>/.claude/rge.agsl as a copy of the bundled Claude Code rules."""
    from rge.agsl.parser import parse_policy

    proj = Path(project_dir)
    if not proj.is_dir():
        print(f"Error: project folder not found: {project_dir}", file=err)
        return 1
    target = proj / ".claude" / "rge.agsl"
    body = STARTER_HEADER.format(version=getattr(rge, "__version__", "?")) + _bundled_text()
    count = len(parse_policy(body))
    # never write through a symlink or junction on the file or .claude folder
    expected = os.path.normcase(os.path.join(os.path.realpath(proj), ".claude", "rge.agsl"))
    if os.path.normcase(os.path.realpath(target)) != expected or os.path.islink(target):
        print(f"Error: {target} (or its .claude folder) is a link; RGE does not write through links. Nothing was "
              "changed; edit the file it points to, or replace the link with a plain file or folder.", file=err)
        return 1
    present = os.path.lexists(target)
    if present and not target.is_file():
        print(f"Error: {target} is not a regular file; nothing was changed.", file=err)
        return 1
    if present and not force:
        print(f"Error: {target} already exists; nothing was changed. Use --force to replace it with a fresh copy "
              f"of the defaults (the current file is saved next to it).", file=err)
        for line in rules_report(str(proj))[1]:
            print(line, file=err)
        return 1
    if dry_run:
        print(f"Would write {target}: a copy of the bundled Claude Code rules ({count} rules)"
              + (", saving the current file next to it." if target.exists() else "."), file=out)
        return 0
    backup = None
    data = body.encode("utf-8")
    leftovers: list[str] = []

    def _cleanup(tmp: str) -> None:  # a stuck temp file is reported rather than failing the write
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            leftovers.append(tmp)

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".rge.agsl.", suffix=".tmp", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if present:
                backup = _reserve_backup(target, target.read_bytes())
                os.replace(tmp, target)  # atomic replace
            else:
                # publish exclusively so a concurrently created file is kept
                try:
                    os.link(tmp, target)
                except FileExistsError:
                    raise FileExistsError(f"{target} appeared meanwhile and was kept") from None
                except OSError as link_exc:
                    # On Windows os.rename never replaces an existing file, so it publishes exclusively when hard
                    # links are unavailable; elsewhere refuse rather than risk overwriting a concurrent file.
                    if not _RENAME_IS_EXCLUSIVE:
                        raise OSError(f"this drive cannot publish a new file exclusively ({link_exc}); copy "
                                      f"{_bundled_path()} to {target} by hand") from None
                    try:
                        os.rename(tmp, target)
                    except FileExistsError:
                        raise FileExistsError(f"{target} appeared meanwhile and was kept") from None
        finally:
            _cleanup(tmp)
    except OSError as exc:
        if present:
            print(f"Error: {exc}. The existing file was not changed"
                  + (f"; a copy of it was saved as {backup}." if backup is not None else "."), file=err)
        else:
            print(f"Error: {exc}. No rule file was written.", file=err)
        return 1
    print(f"Wrote {target}: a copy of the bundled Claude Code rules ({count} rules). It now replaces the bundled "
          f"rules for this project; edit it to change them.", file=out)
    if backup is not None:
        print(f"Previous file saved as {backup}.", file=out)
    for tmp in leftovers:
        print(f"Note: the temporary file {tmp} could not be removed; delete it when it is no longer in use.", file=out)
    return 0


def status(
    *,
    project_dir: str = ".",
    home: str | None = None,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
) -> int:
    home = home or os.path.expanduser("~")
    if not Path(project_dir).is_dir():
        print(f"Error: project folder not found: {project_dir}", file=err)
        return 1
    found = 0
    unread = False
    for sc in SCOPES:
        path = settings_path(sc, project_dir, home)
        if sc == "project" and os.path.realpath(path) == os.path.realpath(settings_path("user", project_dir, home)):
            continue  # the project is the home folder: one file, listed as user
        try:
            data, _ = load_settings(path)
        except SettingsError as exc:
            print(f"{sc:8s} {path}: cannot read ({exc})", file=out)
            unread = True
            continue
        _, handlers, _ = _without_rge(data)
        for h in handlers:
            found += 1
            exe = str(h.get("command", ""))
            state = _python_state(Path(exe))
            pkg = _pkg_of(h)
            pstate = "package ok" if pkg and (Path(pkg) / "rge" / "cc" / "hook.py").is_file() else "package missing"
            print(f"{sc:8s} {path}: {_mode_of(h)}, python {exe} ({state}), {pstate}, timeout {h.get('timeout')}", file=out)
    if not found:
        print("No RGE hook found in the files that could be read." if unread else
              "No RGE hook is registered for this project or user.", file=out)
    for line in _disabled_note(project_dir, home):
        print(line, file=out)
    info, warnings = rules_report(project_dir)
    for line in info + warnings:
        print(line, file=out)
    logs = sorted((Path(home) / ".rge" / "logs" / "claude-code").glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
    last = _last_call(logs, project_dir)
    if last:
        print(f"Last logged call from this project: {last[0]} ({last[1]}).", file=out)
    elif logs:
        print(f"No call from this project in the logs of the last days ({logs[-1].parent}).", file=out)
    else:
        print("No log written yet.", file=out)
    return 0


def _python_state(exe: Path) -> str:
    if not exe.is_file():
        return "missing"
    try:  # a virtual environment whose Python was removed still has its own python.exe, which cannot start
        cfg = (exe.parent.parent / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "ok"
    base = next((ln.split("=", 1)[1].strip() for ln in cfg.splitlines() if ln.split("=", 1)[0].strip() == "home" and "=" in ln), "")
    return "cannot start, its Python was removed" if base and not Path(base).is_dir() else "ok"


def _last_call(logs: list[Path], project_dir: str) -> tuple[str, Path] | None:
    """(local time, log file) of the newest logged call whose session ran in this project."""
    want = os.path.normcase(os.path.abspath(project_dir))
    for log in reversed(logs):
        try:
            lines = log.read_bytes().splitlines()
        except OSError:
            continue
        for raw in reversed(lines):
            try:
                rec = json.loads(raw)
                if os.path.normcase(os.path.abspath(str(rec["session_root"]))) == want:
                    return datetime.fromisoformat(rec["time"]).astimezone().strftime("%Y-%m-%d %H:%M"), log
            except (ValueError, KeyError, TypeError):
                continue
    return None
