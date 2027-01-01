"""Item 20: git commands that take files out of the project ask first, on both hosts.

An untracked .agents/hooks.json (or .claude/settings.local.json) leaves with `git stash -u`, and a freshly added one
also with a plain `git stash` or `git reset --hard`. Without that file RGE is off, so these must not run unasked."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.hook import decide, policy_support
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import BUNDLED_POLICY, decide_cc

REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
STASH, RESET, CLEAN = "ESC-GIT-STASH", "ESC-GIT-RESET", "ESC-GIT-CLEAN"

ASKS = [
    ("git stash", STASH),
    ("git stash -u", STASH),
    ("git stash -a", STASH),
    ("git stash -q", STASH),
    ("git stash --include-untracked", STASH),
    ("git stash --all", STASH),
    ("git stash push", STASH),
    ("git stash push -u -m 'wip'", STASH),
    ("git stash push --include-untracked -- src", STASH),
    ("git stash save wip", STASH),
    ("git stash save -u wip", STASH),
    ("git stash -- src/a.py", STASH),
    ("git -C sub stash -u", STASH),
    ("git -c core.pager=cat stash -u", STASH),
    ("git add -A && git stash", STASH),
    ("git stash -u && git stash drop", STASH),
    ("git stash push -m -h -u", STASH),  # -h is the message here, not a help request
    ("git stash -u -- --help", STASH),
    ("git stash 2>&1", STASH),
    ("git reset --hard", RESET),
    ("git reset --hard HEAD~1", RESET),
    ("git reset -q --hard", RESET),
    ("git reset --har", RESET),  # git accepts a shortened option
    ("git reset --merge", RESET),  # also drops staged files
    ("git add -A && git reset --hard", RESET),
    # Astra round 1: git reads --h as --hard, a forced checkout drops staged files too.
    ("git reset --h HEAD", RESET),
    ("git checkout -f", RESET),
    ("git checkout -- src/a.py", RESET),  # item 33: undoes the changes in the file
    ("git checkout main -- -f", RESET),
    ("git checkout -f HEAD", RESET),
    ("git checkout -qf", RESET),
    ("git checkout --force main", RESET),
    ("git switch -f main", RESET),
    ("git switch --discard-changes main", RESET),
    # Hydrogen, confirming review: git on Windows runs `git stash.exe` as `git stash`.
    ("git stash.exe -u", STASH),
    ("git reset.exe --hard", RESET),
    ("git checkout.exe -f", RESET),
    ("git switch.exe -f main", RESET),
    ("git clean.exe -fdx", CLEAN),
    ("git Clean.EXE -fdx", CLEAN),
    ("git push.exe", "ESC-GIT-PUSH"),
    ("git.exe push.exe origin main", "ESC-GIT-PUSH"),
    # Hydrogen round 1: HEAD is the option's value, not the subcommand.
    ("git --attr-source HEAD stash -u", STASH),
    ("git --attr-source HEAD reset --hard", RESET),
    ("git --attr-source HEAD push", "ESC-GIT-PUSH"),
    ("git stash -k", STASH),
    ("git stash --staged", STASH),
    ("git reset --me", RESET),
    ("git switch --disc main", RESET),
    # Every git clean asks, dry runs too: five review rounds each found another way to make a real one look like a dry run.
    ("git clean", CLEAN),
    ("git clean -n", CLEAN),
    ("git clean -nd", CLEAN),
    ("git clean -i", CLEAN),
    ("git clean -fdx -enode_modules/", CLEAN),
    ("git clean -fdx -e -n", CLEAN),
    ("git clean -fdx --exclude -n", CLEAN),
    ("git clean -fdx -- -n", CLEAN),
    ("git clean -n --no-dry-run -fdx", CLEAN),
    ("git clean -fdxi", CLEAN),
    ("git clean -fdx --e --dr", CLEAN),
    ("git clean -fdx --e -n", CLEAN),
    ("git clean -fdx --end-of-options . --dr", CLEAN),
    ("git clean -fdx --end-of-options . -n", CLEAN),
    ("git clean -fdx --some-new-option -n", CLEAN),
    ("""git clean -fdx . "'--dr'" """, CLEAN),
    ("""git clean -fdx . "'-n'" """, CLEAN),
    ("git clean -fdx '-n'", CLEAN),
    ('git clean -fdx --dr "--no-dry-run"', CLEAN),
    ("git clean -fdx -n '--no-dry-run'", CLEAN),
    ("git clean -fdx -n --no'-dry-run'", CLEAN),
    ("git clean -fdx -n $extra", CLEAN),
    ("git clean -fdx -n *", CLEAN),
    ("git clean -fdx -n @extra", CLEAN),
    ("git clean -nfdx", CLEAN),
    ("git clean -fdxn", CLEAN),
    ("git clean --dry-run -fdx", CLEAN),
    ("git clean -n -e node_modules", CLEAN),
    ("git clean --dr -fdx", CLEAN),
    ("git clean -d --force --quiet -n", CLEAN),
    ("git clean -fd build -n", CLEAN),
    ("git clean -fd 'my build' -n", CLEAN),
    ("git -C clean clean -n", CLEAN),
    ("git clean -ndx -e .venv", CLEAN),
    ("git clean -ndx -e.venv --exclude=node_modules", CLEAN),
    ("git clean -nd -- src", CLEAN),
    ("git clean -nd 2>&1", CLEAN),
    ("git clean -nd | head -5", CLEAN),
    ("git clean -nd .\\build C:/tmp/x", CLEAN),
    ("git clean -fdx . build\\ --dr", CLEAN),  # Astra round 5: an escaped space in bash
    ("""cmd /c "git clean -fdx --dr 'my --no-dry-run folder' ." """, CLEAN),  # cmd splits at the spaces
]
ALLOWED = [
    "git stash list",
    "git stash show",
    "git stash show -p",
    "git stash pop",
    "git stash apply",
    "git stash drop",
    "git stash --help",
    "git stash clear",
    "git stash branch fix",
    "git stash create",
    "git stash list 2>&1",
    "git reset",
    "git reset HEAD~1",
    "git reset --soft HEAD~1",
    "git reset --mixed",
    "git reset HEAD src/a.py",
    "git reset -h",
    "git reset HEAD -- --hard",  # a file name after --
    "git stash push -h",
    "git stash save --help",
    "git clean -h",
    "git clean --help",
    "git stash -h",
    "git stash store abc123",
    "git reset --keep HEAD~1",
    "git checkout --no-force main",
    "git checkout main",
    "git checkout -b fix",
    "git checkout -bfix",
    "git switch -cfix",
    "git switch --force-create fix",
    "git status",
    "git status.exe",
    "git stash.exe list",
    "git log --grep='git stash -u'",
    "echo git stash -u",
    "git commit -m 'git reset --hard'",
]


def _agy(command: str, ws: Path, policy: str = DEFAULT_POLICY_TEMPLATE) -> tuple[str, str | None]:
    d = decide({"workspacePaths": [str(ws)], "toolCall": {"name": "run_command", "args": {"CommandLine": command}}},
               policy, NOW, home=str(ws.parent / "home"), package_dir=PKG)
    return d.decision, d.rule_id


def _cc(command: str, ws: Path, tool: str) -> tuple[str, str | None]:
    d: Any = decide_cc({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": tool,
                        "tool_input": {"command": command}}, session_root=str(ws), home=str(ws.parent / "home"),
                       package_dir=PKG, now=NOW)
    return d.decision, d.rule_id


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    for d in ("ws/src", "ws/sub", "home"):
        (tmp_path / d).mkdir(parents=True)
    return tmp_path / "ws"


@pytest.mark.parametrize("command,rule", ASKS)
def test_asks_on_antigravity(ws: Path, command: str, rule: str) -> None:
    if "&&" in command:  # Windows PowerShell has no &&; Antigravity's shell is PowerShell
        command = command.replace("&&", ";")
    assert _agy(command, ws) == ("force_ask", rule)


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("command,rule", ASKS)
def test_asks_on_claude_code(ws: Path, command: str, rule: str, tool: str) -> None:
    assert _cc(command, ws, tool) == ("force_ask", rule)


@pytest.mark.parametrize("command", ALLOWED)
def test_harmless_forms_stay_allowed(ws: Path, command: str) -> None:
    assert _agy(command, ws)[0] == "allow"
    assert _cc(command, ws, "Bash")[0] == "allow"
    assert _cc(command, ws, "PowerShell")[0] == "allow"


@pytest.mark.parametrize("command,rule", [
    ('bash -c "git stash -u"', STASH),
    ('cmd /c "git stash -u"', STASH),
    ('powershell -Command "git reset --hard"', RESET),
])
def test_asks_inside_another_shell(ws: Path, command: str, rule: str) -> None:
    assert _agy(command, ws) == ("force_ask", rule)
    assert _cc(command, ws, "Bash") == ("force_ask", rule)


def test_asks_with_a_line_continuation(ws: Path) -> None:
    assert _cc("git stash \\\n -u", ws, "Bash") == ("force_ask", STASH)


def test_asks_inside_a_script(ws: Path) -> None:
    (ws / "tidy.sh").write_text("#!/bin/bash\ngit stash -u\n", encoding="utf-8")
    assert _agy("bash tidy.sh", ws)[0] == "force_ask"
    assert _cc("bash tidy.sh", ws, "Bash")[0] == "force_ask"


def test_a_rule_can_block_them(ws: Path) -> None:
    text = ("RULE NO-STASH : EVERYONE cannot git_stash_push ON ANY -> deny ;\n"
            "RULE NO-RESET : EVERYONE cannot git_reset_hard ON ANY -> deny ;\n")
    report = policy_support(text)
    assert report.ok and report.warnings == (), report
    assert _agy("git stash", ws, text) == ("deny", "NO-STASH")
    assert _agy("git reset --hard", ws, text) == ("deny", "NO-RESET")
    assert _agy("git stash list", ws, text)[0] == "allow"


def test_both_hosts_have_the_rules() -> None:
    for text in (DEFAULT_POLICY_TEMPLATE, BUNDLED_POLICY.read_text(encoding="utf-8")):
        rules = {r.id: (r.principal, r.verb, r.action, r.resource, r.effect) for r in parse_policy(text)}
        assert rules[STASH] == ("EVERYONE", "can", "git_stash_push", "ANY", "escalate")
        assert rules[RESET] == ("EVERYONE", "can", "git_reset_hard", "ANY", "escalate")
