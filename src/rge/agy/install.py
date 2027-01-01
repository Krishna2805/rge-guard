"""Installation and configuration of Antigravity pre-tool hook files."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, TextIO

import rge
from rge.agsl.parser import AGSLParseError, AGSLSemanticError, parse_policy
from rge.agy.hook import policy_support

__all__ = [
    "DEFAULT_POLICY_SHA256",
    "DEFAULT_POLICY_TEMPLATE",
    "HOOKS_JSON_CONTENT",
    "NOTES",
    "install",
    "is_default_policy",
    "is_rge_wrapper",
    "uninstall",
]

HOOKS_JSON_CONTENT: dict[str, Any] = {
    "rge": {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "rge_hook.cmd",
                        "timeout": 30,
                    }
                ],
            }
        ]
    }
}

DEFAULT_POLICY_TEMPLATE: str = (
    "# RGE policy for Antigravity\n"
    "# Rules are checked before every tool call.\n"
    "# Times (WHEN TIME AFTER/BEFORE HH:MM) are this machine's local time.\n"
    "# COUNT and WHEN APPROVED BY are not supported (the hook denies every call if they appear).\n"
    '# An escalation is an approval prompt that --dangerously-skip-permissions approves and headless "agy -p" denies, so rules that must always hold should be deny rules.\n'
    "#\n"
    "# An example of a rule for your own files: README.md asks before it is changed. Copy the two lines, each with a new name, for any\n"
    "# other file or folder, with its path from the project folder: CHANGELOG.md, docs/guide.md, src.\n"
    "# To block instead of ask, write cannot ... -> deny. How to protect all of docs/, also from scripts: README, section Rules.\n"
    "RULE ESC-README-WRITE : EVERYONE can write_file ON README.md -> escalate ;\n"
    "RULE ESC-README-DEL : EVERYONE can delete_file ON README.md -> escalate ;\n"
    "RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;\n"
    "RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;\n"
    "# Agent instruction files (.agents/skills) ask; the rest of .agents stays denied.\n"
    "RULE ESC-INSTRUCTIONS-WRITE : EVERYONE can write_file ON AgentInstructions -> escalate ;\n"
    "RULE ESC-INSTRUCTIONS-DEL : EVERYONE can delete_file ON AgentInstructions -> escalate ;\n"
    "# A delete of a whole folder tree asks.\n"
    "RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;\n"
    "RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate ;\n"
    "RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate ;\n"
    "# These can take RGE's own hooks.json out of the project, which would switch RGE off.\n"
    "RULE ESC-GIT-STASH : EVERYONE can git_stash_push ON ANY -> escalate ;\n"
    "RULE ESC-GIT-RESET : EVERYONE can git_reset_hard ON ANY -> escalate ;\n"
    "RULE ESC-SEND-INPUT : EVERYONE can send_input ON ANY -> escalate ;\n"
    "# A command built at run time (Invoke-Expression on a variable, an encoded command) cannot be read: ask.\n"
    "RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;\n"
    "# A script file that writes protected or instruction paths, or cannot be inspected, asks for approval; one that writes docs/ runs.\n"
    "RULE ALLOW-SCRIPT-DOCS : EVERYONE can script_write ON DocsDir -> allow ;\n"
    "RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;\n"
    "RULE ESC-SCRIPT-INSTRUCTIONS : EVERYONE can script_write ON AgentInstructions -> escalate ;\n"
    "RULE ESC-SCRIPT-UNINSPECTED : EVERYONE can script_uninspected ON ANY -> escalate ;\n"
)

_HOOK_BOOTSTRAP: str = (
    "import sys;sys.path.insert(0,sys.argv[1]);"
    "from rge.cli import main;sys.exit(main(['hook']))"
)

# Every default rule file `rge init` has written, as sha256 of its LF-normalized text, oldest first.
# When DEFAULT_POLICY_TEMPLATE changes, append the new hash so `rge uninstall` only deletes unchanged defaults.
DEFAULT_POLICY_SHA256: tuple[str, ...] = (
    "1605adee3e3543c26099b430dd923612e99aeeec653237b5de956505e92ea487",
    "e4569effb60a7ee48a35195ee3f726544a37e1797e5da6fb5b4c43b0ec4be254",
    "7ef93ca1dccd7b07a47025e3807bd26bf06ac167176f5fc1fe4c7fae2ccfb248",
    "71bd680eb96bfcbff7a0ad8ddbedf5dc43d780c3cf4160940d6120ab9671b528",
    "3486a5045b7fa2b7125ef767dd66f0091b6036a451fb12009fce341fea6eb50e",
    "aeafe7c798afdedb019a3e11deebbb6916b974123587491af9b92265ddaad1e8",  # no approval clause
    "84744c16774bafd19d649c8185796b466a117f6a851fbbf69426b59e27538ebf",  # stash and hard reset
    "a17fdadba5889bf1df846e68ac2832af0c091df207a62d8e3204f2d161abf910",  # recursive delete
    "5675898d24635e16d82794d543a1a06bc84b491355e898ab7f98dcdf2aecc02e",  # docs free, README.md asks (current)
)

_WRAPPER_DENY = re.escape('{"decision":"deny","reason":"RGE hook failed - blocked (fail closed)"}')
# The reason string must stay free of cmd metacharacters.
_DENY_LINE = ('{"decision":"deny","reason":"RGE could not run - blocked. If the Python that RGE uses was moved or removed, install RGE again and '
              'run py -m rge init --force in this project."}')
# Paths as rge init writes them into the wrapper: absolute (drive or UNC), printable ASCII, no quote, "%" doubled.
# Anything else (%~dp0, relative path, env var) is a user modification, so the wrapper is kept on uninstall.
_PATH_BODY = r'(?:[A-Za-z]:\\|\\\\)(?:[ -!#-$&-~]|%%)*'
_QUOTED = '"' + _PATH_BODY + '"'
# Every wrapper text `rge init` has written (LF line endings; the two paths vary). Current form is last.
_WRAPPER_FORMS: tuple[re.Pattern[str], ...] = tuple(re.compile(p) for p in (
    rf'@echo off\nset "PYTHONPATH={_PATH_BODY}"\n{_QUOTED} -X utf8 -m rge hook\nif errorlevel 1 echo {_WRAPPER_DENY}\n?',
    rf'@echo off\n{_QUOTED} -I -X utf8 -c "{re.escape(_HOOK_BOOTSTRAP)}" {_QUOTED}\n'
    rf'if errorlevel 1 echo {_WRAPPER_DENY}\n?',
    rf'@echo off\n{_QUOTED} -I -X utf8 -c "{re.escape(_HOOK_BOOTSTRAP)}" {_QUOTED}\n'
    rf'if %errorlevel% neq 0 echo {_WRAPPER_DENY}\n?',
    rf'@echo off\n{_QUOTED} -I -X utf8 -c "{re.escape(_HOOK_BOOTSTRAP)}" {_QUOTED}\n'
    rf'if %errorlevel% neq 0 echo {re.escape(_DENY_LINE)}\n?',
))
# Antigravity 2.40.0 runs the tool call if the hook command fails, so print a fallback deny when the wrapper is
# missing. The wrapper exits 0 on success so `|| echo` does not run twice; parens preserve path quotes in cmd.
# The reason string must stay free of cmd metacharacters.
_MISSING_DENY = ('{"decision":"deny","reason":"RGE hook could not run - blocked. Run rge init --force on this project, or '
                 'restart Antigravity if you removed RGE."}')


def _hook_command(cmd_file: Path) -> str:
    return f'("{cmd_file}") || echo {_MISSING_DENY}'


# Matches RGE handler commands in hooks.json: bare name, quoted absolute wrapper path (including drive-root
# "D:\.agents\rge_hook.cmd" and requiring a leading backslash after the colon), or wrapper with fallback deny.
_WRAPPER_PATH = r'"(?:[A-Za-z]:\\(?:[^"\r\n]*\\)?|\\\\[^"\r\n]*\\)\.agents\\rge_hook\.cmd"'
_RGE_COMMAND = re.compile(rf'(?i:rge_hook\.cmd|{_WRAPPER_PATH})|\((?i:{_WRAPPER_PATH})\) \|\| echo '
                          rf'{re.escape(_MISSING_DENY)}')
# Matches remaining hooks.json entries that may run RGE (wrapper name/8.3 short name, rge CLI, -m rge, rge.cli/agy)
# searched against decoded JSON so escaped names still match.
_RUNS_RGE = re.compile(r'rge_hook|rge_ho~|(?<![\w.-])rge(?:\.exe)?(?![\w.-])|-m\s*rge(?![\w-])|\brge\.(?:cli|agy)\b',
                       re.IGNORECASE)


def _runs_rge(value: Any) -> bool:
    return bool(_RUNS_RGE.search(json.dumps(value, ensure_ascii=False)))

NOTES: tuple[str, ...] = (
    "1. Start a new chat; the Antigravity app (2.40.0) needed no restart. Check it: ask the agent to create .agents/test.txt; "
    "the default rules block it and name DENY-PROTECTED-WRITE. If it is not blocked, restart the host (IDE, app or CLI) completely, also from the system tray.",
    "2. Policy times use this machine's local clock.",
    '3. Escalations show the host\'s approval prompt. Headless "agy -p" denies them; --dangerously-skip-permissions approves them. Rules that must always hold need to be deny rules.',
    "4. COUNT and WHEN APPROVED BY rules are not supported; the hook denies every call if the policy contains them.",
    "5. The wrapper (.agents/rge_hook.cmd) pins the Python path; moving or deleting that interpreter makes every call deny (fail closed).",
    "6. hooks.json names the wrapper by absolute path; after moving the project, run rge init --force again (until then every call is blocked if the wrapper is gone from the old path). "
    "Without hooks.json itself RGE is off.",
    "7. To remove RGE from this project: rge uninstall (it keeps the logs and a rule file you changed).",
    "8. Decisions are logged to ~/.rge/logs/antigravity/<date>.jsonl and kept 7 days; rge logs prune "
    "deletes everything dated before today at once.",
)


_NOTE_OWN_RULES = ("1. Start a new chat; the Antigravity app (2.40.0) needed no restart. Check it with a call that your own rule file "
                   "blocks or asks about. If nothing happens, restart the host (IDE, app or CLI) completely, also from the system tray.")


def _is_ascii(s: str) -> bool:
    try:
        s.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def _report_missing_defaults(agsl_file: Path, out_stream: TextIO) -> None:
    """Report default rules missing from an existing custom rule file and show lines to add."""
    from rge.agsl.coverage import missing_defaults, rule_line
    from rge.agsl.parser import AGSLParseError, AGSLSemanticError

    try:
        custom = parse_policy(agsl_file.read_text(encoding="utf-8-sig"))
    except (AGSLParseError, AGSLSemanticError, OSError, UnicodeDecodeError):
        return  # the policy check below already reports an invalid file
    if not policy_support(custom).ok:
        return
    missing = missing_defaults(custom, parse_policy(DEFAULT_POLICY_TEMPLATE), ("AntigravityAgent",))
    if not missing:
        return
    from rge.agsl.coverage import QUALIFIER, describe
    from rge.agy.hook import builtin_escalation
    ids = {r.id for r in custom}
    absent = [r for r in missing if r.id not in ids]
    renamed = [r for r in missing if r.id in ids]  # never suggest a duplicate rule ID
    if absent:
        out_stream.write(f"note: {agsl_file.name} has no rule for {len(absent)} of the current defaults; to get them, "
                         f"add these lines to it:\n")
        for r in absent:
            out_stream.write(f"  {rule_line(r, DEFAULT_POLICY_TEMPLATE)}\n")
    for r in renamed:
        out_stream.write(f"note: {agsl_file.name} has a rule named {r.id} that does not cover that default (a time "
                         f"window, another agent, or another action or resource); review it. The default is: {rule_line(r, DEFAULT_POLICY_TEMPLATE)}\n")
    out_stream.write(f"  without them ({QUALIFIER}): " + "; ".join(describe(r, builtin_escalation) for r in missing)
                     + "\n")


def install(
    project_dir: str | Path = ".",
    force: bool = False,
    python_exe: str | None = None,
    package_parent: str | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    home: str | None = None,
) -> int:
    """Install or update .agents/hooks.json, rge_hook.cmd, and rge.agsl. With ``force``, a hooks.json or wrapper that
    holds something RGE did not write is saved under ~/.rge/backups first."""
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    proj_path = Path(project_dir).resolve()
    agents_dir = proj_path / ".agents"
    hooks_file = agents_dir / "hooks.json"
    cmd_file = agents_dir / "rge_hook.cmd"
    agsl_file = agents_dir / "rge.agsl"
    if not proj_path.is_dir():  # prevent mistyped path from creating a new folder
        err_stream.write(f"Error: project folder not found: {project_dir}\n")
        return 1
    if agents_dir.exists() and not agents_dir.is_dir():
        err_stream.write(f"Error: {agents_dir} is not a folder. Nothing was changed.\n")
        return 1

    resolved_python = (
        str(Path(python_exe).resolve())
        if python_exe is not None
        else os.path.abspath(sys.executable)
    )
    if package_parent is not None:
        resolved_pkg_parent = str(Path(package_parent).resolve())
    else:
        resolved_pkg_parent = str(Path(rge.__file__).resolve().parent.parent)

    if not _is_ascii(resolved_python) or not _is_ascii(resolved_pkg_parent):
        err_stream.write(
            "Error: python executable and package directory paths must contain ASCII characters only "
            "(Windows cmd batch files run in OEM code page).\n"
        )
        return 1

    if re.search(r"%[^%]+%", str(cmd_file)):  # cmd cannot reliably escape %NAME%
        err_stream.write(
            f"WARNING: {proj_path} contains a %NAME% part. If a variable of that name exists, Windows looks for the hook "
            "in another folder and calls are usually blocked; rename the folder and run rge init --force again.\n"
        )

    hooks_data: dict[str, Any]
    if hooks_file.exists():
        try:
            parsed = json.loads(hooks_file.read_text(encoding="utf-8-sig"))  # PowerShell 5.1 writes a BOM
            if not isinstance(parsed, dict):
                err_stream.write(
                    f"Error: existing {hooks_file} is not a JSON object.\n"
                )
                return 1
            hooks_data = parsed
        except Exception as exc:
            err_stream.write(
                f"Error: existing {hooks_file} is not valid JSON: {exc}\n"
            )
            return 1

        if not force:
            err_stream.write(
                f"Error: {hooks_file} already exists. Use --force to update.\n"
            )
            return 1
    else:
        hooks_data = {}

    if cmd_file.exists() and not force:
        err_stream.write(
            f"Error: {cmd_file} already exists. Use --force to overwrite.\n"
        )
        return 1

    rules = parse_policy(DEFAULT_POLICY_TEMPLATE)
    support = policy_support(rules)
    if not support.ok:
        err_stream.write(
            f"Internal error: default policy template invalid: {support.errors}\n"
        )
        return 1

    from rge.cc.install import save_backup

    old_entry = hooks_data.get("rge")
    for path, ours in ((hooks_file, old_entry is None or _is_rge_entry(old_entry)),
                       (cmd_file, cmd_file.is_file() and is_rge_wrapper(cmd_file.read_bytes()))):
        if path.is_file() and not ours:
            saved = save_backup(path, path.read_bytes(), Path(home or os.path.expanduser("~")) / ".rge" / "backups", "agy")
            out_stream.write(f"{path.name} held something RGE did not write; the previous file was saved as {saved}\n")
    agents_dir.mkdir(exist_ok=True)

    # Update hooks.json (preserve other top-level keys). The command names the wrapper by its
    # absolute, quoted path: the headless CLI (1.5.16) does not run hooks with cwd = .agents, so a
    # bare "rge_hook.cmd" was not found there. Moving the project means re-running rge init.
    rge_entry = copy.deepcopy(HOOKS_JSON_CONTENT["rge"])
    rge_entry["PreToolUse"][0]["hooks"][0]["command"] = _hook_command(cmd_file)
    hooks_data["rge"] = rge_entry
    hooks_file.write_text(json.dumps(hooks_data, indent=2) + "\n", encoding="utf-8")
    out_stream.write(f"wrote {hooks_file.relative_to(proj_path)}\n")

    # Write rge_hook.cmd. Isolated mode (-I) keeps the working directory, PYTHONPATH and the
    # user site directory off sys.path, so a stray rge module next to hooks.json cannot replace
    # the package; the package directory is passed as an argument and inserted explicitly.
    py_escaped = resolved_python.replace("%", "%%")
    pkg_arg = resolved_pkg_parent + "\\" if resolved_pkg_parent.endswith("\\") else resolved_pkg_parent
    pkg_escaped = pkg_arg.replace("%", "%%")
    cmd_lines = [
        "@echo off",
        f'"{py_escaped}" -I -X utf8 -c "{_HOOK_BOOTSTRAP}" "{pkg_escaped}"',
        # "if errorlevel 1" misses negative exit codes (a hard crash such as 0xC0000005), which
        # would leave the host with no output; compare the code itself so any non-zero exit denies.
        "if %errorlevel% neq 0 echo " + _DENY_LINE,
    ]
    cmd_text = "\r\n".join(cmd_lines) + "\r\n"
    cmd_file.write_bytes(cmd_text.encode("ascii"))
    out_stream.write(f"wrote {cmd_file.relative_to(proj_path)}\n")

    if agsl_file.exists():
        out_stream.write(f"kept existing policy ({agsl_file.relative_to(proj_path)})\n")
        _report_missing_defaults(agsl_file, out_stream)
    else:
        agsl_file.write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
        out_stream.write(f"wrote {agsl_file.relative_to(proj_path)}\n")

    blocks_own_files = False
    try:
        disk_rules = parse_policy(agsl_file.read_text(encoding="utf-8-sig"))
        disk_support = policy_support(disk_rules)
        blocks_own_files = any(r.id == "DENY-PROTECTED-WRITE" for r in disk_rules)
        for err in disk_support.errors:
            err_stream.write(f"WARNING: {err} - rge hook would deny every call\n")
        for warn in disk_support.warnings:
            err_stream.write(f"WARNING: {warn}\n")
    except (AGSLParseError, AGSLSemanticError, OSError, UnicodeDecodeError) as exc:
        err_stream.write(f"WARNING: unparsable policy ({exc}) - rge hook would deny every call\n")

    out_stream.write("\nNotes:\n")
    for note in (NOTES if blocks_own_files else (_NOTE_OWN_RULES, *NOTES[1:])):
        out_stream.write(f"{note}\n")

    from rge.cc.install import _disabled_note, _entries

    user = os.path.expanduser("~")
    if not any(mode == "enforce" for *_, mode in _entries(str(proj_path), user, ())) or _disabled_note(str(proj_path), user):
        out_stream.write(f'\nThis covers Antigravity only. Claude Code is not protected in this project yet; if you use it too, run: rge cc install "{proj_path}"\n')

    return 0


def _normalized(data: bytes) -> str | None:
    try:
        return data.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return None


def is_rge_wrapper(data: bytes) -> bool:
    """True when `data` is a wrapper exactly as some version of `rge init` wrote it (paths as the installer writes
    them: absolute, ASCII, "%" doubled)."""
    text = _normalized(data)
    return text is not None and any(f.fullmatch(text) for f in _WRAPPER_FORMS)


def is_default_policy(data: bytes) -> bool:
    """True when `data` is a default rule file exactly as some version of `rge init` wrote it."""
    text = _normalized(data)
    return text is not None and hashlib.sha256(text.encode("utf-8")).hexdigest() in DEFAULT_POLICY_SHA256


def _is_rge_entry(entry: Any) -> bool:
    """True when `entry` has the exact shape written by `rge init`; anything else causes uninstall to refuse."""
    if not isinstance(entry, dict) or set(entry) != {"PreToolUse"}:
        return False
    groups = entry["PreToolUse"]
    if not isinstance(groups, list) or not groups:
        return False
    for g in groups:
        if not isinstance(g, dict) or set(g) != {"matcher", "hooks"} or g["matcher"] != "*":
            return False
        if not isinstance(g["hooks"], list) or not g["hooks"]:
            return False
        for h in g["hooks"]:
            if not isinstance(h, dict) or not {"type", "command"} <= set(h) <= {"type", "command", "timeout"}:
                return False
            if h["type"] != "command" or not isinstance(h["command"], str) or not _RGE_COMMAND.fullmatch(h["command"]):
                return False
            t = h.get("timeout", 30)
            if isinstance(t, bool) or not isinstance(t, (int, float)) or t <= 0:
                return False
    return True


def _lstat(path: Path) -> os.stat_result | None:
    """Return lstat result, or None if missing; raises on other inspection errors (unlike lexists)."""
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _same_place(path: Path) -> bool:
    return os.path.normcase(os.path.realpath(path)) == os.path.normcase(str(path))


def uninstall(
    project_dir: str | Path = ".",
    dry_run: bool = False,
    home: str | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Undo `rge init`: remove RGE's hooks.json entry (backing up first) and unchanged wrapper/default rule files.

    Refuses symlinks/junctions on `.agents` or `hooks.json` and stops without deleting files if `hooks.json` cannot
    be safely updated, so the wrapper is never removed while still referenced.
    """
    from rge.cc.install import SettingsChanged, SettingsError, _finite, _no_duplicates, _reject_constant, \
        write_settings
    import rge.cc.install as cc_install

    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    proj = Path(project_dir).resolve()
    if not proj.is_dir():
        err.write(f"Error: project folder not found: {project_dir}\n")
        return 1
    agents = proj / ".agents"
    hooks_file, cmd_file, agsl_file = agents / "hooks.json", agents / "rge_hook.cmd", agents / "rge.agsl"
    audit_file = agents / "rge_audit.jsonl"
    backup_dir = Path(home or os.path.expanduser("~")) / ".rge" / "backups"
    kept: list[str] = []

    def refuse(why: str) -> int:
        err.write(f"Error: {why}. Nothing was changed.\n")
        return 1

    # Verify .agents is a real directory before inspecting or changing anything inside it.
    try:
        st = _lstat(agents)
    except OSError as exc:
        return refuse(f"{agents} cannot be inspected ({exc})")
    if st is None:
        out.write(f"No RGE hook entry, wrapper or default rule file to remove in {proj} (no .agents folder).\n")
        return 0
    if stat.S_ISLNK(st.st_mode) or not _same_place(agents):
        return refuse(f"{agents} is a link or junction to {os.path.realpath(agents)}; uninstall would change that "
                      "folder for every project using it. Remove RGE there by hand")
    if not stat.S_ISDIR(st.st_mode):
        return refuse(f"{agents} is not a folder")
    agents_id = (st.st_dev, st.st_ino)

    def load_hooks() -> tuple[bytes | None, Any, os.stat_result | None]:
        """(bytes, parsed, lstat) or Nones when hooks.json is absent. Raises ValueError with the reason to refuse."""
        try:
            hst = _lstat(hooks_file)
        except OSError as exc:
            raise ValueError(f"{hooks_file} cannot be inspected ({exc})") from exc
        if hst is None:
            return None, None, None
        if stat.S_ISLNK(hst.st_mode) or not stat.S_ISREG(hst.st_mode) or not _same_place(hooks_file):
            raise ValueError(f"{hooks_file} is a link or not a regular file; edit it by hand")
        try:
            raw = hooks_file.read_bytes()
            data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_no_duplicates,
                              parse_constant=_reject_constant, parse_float=_finite)
        except (OSError, UnicodeDecodeError, ValueError, RecursionError, SettingsError) as exc:
            raise ValueError(f"{hooks_file} cannot be read as JSON ({exc}); remove its \"rge\" entry by hand, then "
                             "run rge uninstall again") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{hooks_file} is not a JSON object")
        return raw, data, hst

    # Inspect hooks.json and plan the removal; abort before touching anything if unsafe.
    try:
        hooks_original, data, hooks_st = load_hooks()
    except ValueError as exc:
        return refuse(str(exc))
    hooks_new: dict[str, Any] | None = None
    others_name_wrapper = False
    suspects: list[str] = []
    if data is not None:
        if "rge" in data and not _is_rge_entry(data["rge"]):
            return refuse(f"the \"rge\" entry in {hooks_file} holds content rge init does not write; edit it by hand")
        rest = {k: v for k, v in data.items() if k != "rge"}
        if "rge" in data:
            hooks_new = rest
        others_name_wrapper = _runs_rge(rest)
        suspects = [k for k, v in rest.items() if _runs_rge({k: v})]

    # Plan deletion of wrapper and rule file only when unchanged and not links.
    def plan(path: Path, recognise: Any, changed: str) -> bytes | None:
        try:
            fst = _lstat(path)
        except OSError as exc:
            kept.append(f"{path} (it cannot be inspected: {exc})")
            return None
        if fst is None:
            return None
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            kept.append(f"{path} (a link or not a regular file; rge init never writes one)")
            return None
        try:
            data = path.read_bytes()
        except OSError as exc:
            kept.append(f"{path} (it cannot be read: {exc})")
            return None
        if not recognise(data):
            # Omit deletion hint while another entry may still run RGE.
            hint = "" if others_name_wrapper else "; delete it yourself if you do not need it"
            kept.append(f"{path} ({changed}{hint})")
            return None
        return data

    wrapper = plan(cmd_file, is_rge_wrapper, "it is not a wrapper rge init writes")
    rules = plan(agsl_file, is_default_policy, "your rules: it differs from every default rule file RGE has written")
    held_for_others: list[Path] = []  # unchanged RGE files kept only because another entry may run RGE
    if others_name_wrapper:  # the remaining entry needs both wrapper and rules
        for path, planned in ((cmd_file, wrapper), (agsl_file, rules)):
            if planned is not None:
                kept.append(f"{path} (another entry in hooks.json may still run RGE, which needs it)")
                held_for_others.append(path)
        wrapper = rules = None
    if os.path.isfile(audit_file):
        kept.append(f"{audit_file} (the old audit log; RGE now logs to ~/.rge/logs/antigravity)")

    hooks_delete = hooks_new is not None and not hooks_new
    if hooks_new is None and wrapper is None and rules is None:
        out.write(f"No RGE hook entry, wrapper or default rule file to remove in {agents}.\n")
    elif dry_run:
        if hooks_delete:
            out.write(f"Would delete {hooks_file} (the \"rge\" entry is its only entry; a copy goes to {backup_dir}).\n")
        elif hooks_new is not None:
            out.write(f"Would remove the \"rge\" entry from {hooks_file} (other entries are kept; a copy goes to "
                      f"{backup_dir}).\n")
        for path, planned in ((cmd_file, wrapper), (agsl_file, rules)):
            if planned is not None:
                out.write(f"Would delete {path}.\n")

    if dry_run:
        for line in kept:
            out.write(f"Would keep: {line}\n")
        return 0

    # Apply: hooks.json first, so the host stops naming the wrapper before the wrapper goes.
    def same_agents() -> bool:
        """True if .agents is still the same real directory we inspected."""
        try:
            a = _lstat(agents)
        except OSError:
            return False
        return a is not None and not stat.S_ISLNK(a.st_mode) and stat.S_ISDIR(a.st_mode) and _same_place(agents) \
            and (a.st_dev, a.st_ino) == agents_id

    rc = 0
    if hooks_new is not None:
        assert hooks_original is not None and hooks_st is not None
        hooks_id = (hooks_st.st_dev, hooks_st.st_ino)

        def place_unchanged() -> None:
            try:
                h = _lstat(hooks_file)
            except OSError as exc:
                raise SettingsChanged(f"{hooks_file} cannot be inspected ({exc})") from exc
            if not same_agents():
                raise SettingsChanged(f"{agents} changed while RGE was editing it")
            if h is None or stat.S_ISLNK(h.st_mode) or (h.st_dev, h.st_ino) != hooks_id:
                raise SettingsChanged(f"{hooks_file} changed while RGE was editing it")

        try:
            if hooks_delete:
                def unchanged() -> None:
                    place_unchanged()
                    if hooks_file.read_bytes() != hooks_original:
                        raise SettingsChanged(f"{hooks_file} changed while RGE was editing it")
                unchanged()
                backup = cc_install.save_backup(hooks_file, hooks_original, backup_dir, "agy")
                unchanged()  # do not delete if edited while backup was written
                hooks_file.unlink()
                done = (f"Deleted {hooks_file} (the \"rge\" entry was its only entry; previous file saved as "
                        f"{backup}).\n")
            else:
                backup = write_settings(hooks_file, hooks_new, hooks_original, backup_dir, "agy",
                                        before_replace=place_unchanged)
                done = f"Removed the \"rge\" entry from {hooks_file} (previous file saved as {backup}).\n"
        except (SettingsError, OSError) as exc:
            err.write(f"Error: {exc}. The project was not changed; run rge uninstall again.\n")
            return 1
        out.write(done)  # report completion after file change succeeds

    def still_safe() -> str | None:
        """Re-check .agents and hooks.json just before deleting a file; return refusal reason or None."""
        if not same_agents():
            return f"{agents} changed"
        try:
            _, data_now, _ = load_hooks()
        except ValueError as exc:
            return str(exc)
        if data_now is not None and _runs_rge(data_now):
            return f"{hooks_file} may run RGE again"
        return None

    deleted = 0
    for path, planned in ((cmd_file, wrapper), (agsl_file, rules)):
        if planned is None:
            continue
        reason = still_safe()
        if reason is not None:
            err.write(f"Error: {reason}; the uninstall was not finished: {path} and the files after it were kept.\n")
            rc = 1
            break
        try:
            fst = _lstat(path)
            if fst is None or stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode) or \
                    path.read_bytes() != planned:
                kept.append(f"{path} (it changed while RGE was running)")
                continue
            path.unlink()
        except OSError as exc:
            err.write(f"Error: could not delete {path}: {exc}\n")
            rc = 1
            continue
        deleted += 1
        out.write(f"Deleted {path}.\n")
    for line in kept:
        out.write(f"Kept: {line}\n")
    # Antigravity 2.40.0 rereads hooks.json automatically; advise restart in case other versions do not.
    if_blocked = ("If RGE still blocks tool calls, restart Antigravity completely (also from the system tray) and end any "
                  "running agy session.\n")
    if others_name_wrapper:
        # Never advise deleting a file kept for its own reason (changed, unreadable, or a link).
        one = len(suspects) == 1
        names = ", ".join(json.dumps(k, ensure_ascii=False) for k in suspects)
        held = " and ".join(p.name for p in held_for_others)
        text = (f"RGE may stay active: the hooks.json entr{'y' if one else 'ies'} {names} mention{'s' if one else ''} "
                f"rge_hook.cmd or the rge command. Check {'it' if one else 'them'} and remove only RGE entries you no "
                "longer need, then run rge uninstall again.")
        if held:
            single = len(held_for_others) == 1
            text += (f" {held} {'was' if single else 'were'} kept only for {'that entry' if one else 'those entries'} "
                     f"and {'is an unchanged file' if single else 'are unchanged files'} rge init wrote: rge uninstall "
                     f"removes {'it' if single else 'them'} once no entry names RGE, or delete "
                     f"{'it' if single else 'them'} yourself if "
                     f"{'that entry does not run RGE' if one else 'none of those entries runs RGE'}.")
        out.write(text + "\n")
    if hooks_new is not None:
        out.write("Antigravity rereads hooks.json by itself (seen in the app, version 2.40.0). " + if_blocked)
    elif deleted:
        out.write("No hook entry was registered in hooks.json. " + if_blocked)
    return rc
