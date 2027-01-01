"""Batch 4 item 5 (Krishna 2026-12-14, Q3 option b): a recursive delete is its own action, `delete_recursive`, emitted
next to the usual `delete_file` (a flag action, always ON ANY). The Claude Code defaults ask for it (ESC-RECURSIVE-DEL);
the Antigravity defaults have no rule for it. A recursive delete of a protected place is still denied (deny beats
escalate). Review point: count the prompts on both replays (WORKLOG)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.adapter import adapt
from rge.agy.hook import decide, policy_support
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.agy.paths import PathConfig
from rge.agsl.parser import parse_policy
from rge.cc.hook import BUNDLED_POLICY, decide_cc

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")


@pytest.fixture
def env(tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "proj"
    for d in (".claude", "build/sub", "docs/old", "tools"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    return {"root": root, "home": home}


def _cc(env: dict[str, Path], tool: str, command: str) -> Any:
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]), "tool_name": tool,
               "tool_input": {"command": command}}
    return decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)


def test_bundled_cc_rules_ask_for_recursive_deletes() -> None:
    rules = {r.id: r for r in parse_policy(BUNDLED_POLICY.read_text(encoding="utf-8"))}
    r = rules["ESC-RECURSIVE-DEL"]
    assert (r.principal, r.verb, r.action, r.resource, r.effect, r.modifier) == (
        "EVERYONE", "can", "delete_recursive", "ANY", "escalate", None)


def test_rules_on_the_new_action_are_supported() -> None:
    text = "RULE X : EVERYONE cannot delete_recursive ON ANY -> deny ;\n"
    report = policy_support(text)
    assert report.ok and report.warnings == (), report


@pytest.mark.parametrize("tool,command", [
    ("Bash", "rm -r build"),
    ("Bash", "rm -rf build"),
    ("Bash", "rm -fr build"),
    ("Bash", "rm -R build"),
    ("Bash", "rm -rfv build"),
    ("Bash", "rm --recursive build"),
    ("Bash", "rm -r -f build/sub"),
    ("PowerShell", "Remove-Item -Recurse build"),
    ("PowerShell", "Remove-Item build -Recurse -Force"),
    ("PowerShell", "Remove-Item -Recurse:$true build"),
    ("PowerShell", "ri -Rec build"),
    ("PowerShell", "rm -r build"),
    ("PowerShell", "cmd /c rd /s /q build"),
    ("PowerShell", "cmd /c rmdir /S build"),
    ("PowerShell", "cmd /c del /s build\\*.tmp"),
    ("Bash", "rm -r docs/old"),
])
def test_recursive_delete_asks_on_claude_code(env: dict[str, Path], tool: str, command: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-RECURSIVE-DEL"), (command, d)


@pytest.mark.parametrize("tool,command", [
    ("Bash", "rm build/a.txt"),
    ("Bash", "rm -f build/a.txt"),
    ("Bash", "rm -i build/a.txt"),
    ("Bash", "rm --force build/a.txt"),
    ("Bash", "rmdir build/sub"),
    ("PowerShell", "Remove-Item build\\a.txt"),
    ("PowerShell", "Remove-Item build\\a.txt -Force"),
    ("PowerShell", "Remove-Item -Recurse:$false build\\a.txt"),
    ("PowerShell", "cmd /c rd build\\sub"),
    ("PowerShell", "cmd /c del build\\a.tmp"),
])
def test_plain_delete_stays_allowed(env: dict[str, Path], tool: str, command: str) -> None:
    d = _cc(env, tool, command)
    assert d.decision == "allow", (command, d)


@pytest.mark.parametrize("tool,command,rule", [
    ("Bash", "rm -rf .claude", "DENY-PROTECTED-DEL"),
    ("PowerShell", "Remove-Item -Recurse -Force .claude", "DENY-PROTECTED-DEL"),
])
def test_recursive_delete_of_a_protected_place_is_still_denied(env: dict[str, Path], tool: str, command: str,
                                                               rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == ("deny", rule), d


def test_recursive_delete_inside_a_script_asks(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "clean.sh").write_text("rm -rf build\n", encoding="utf-8")
    d = _cc(env, "Bash", "bash tools/clean.sh")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-RECURSIVE-DEL"), d


def test_antigravity_asks_too(tmp_path: Path) -> None:  # item 33
    ws = str(tmp_path / "ws")
    payload = {"workspacePaths": [ws], "toolCall": {"name": "run_command",
                                                    "args": {"CommandLine": "Remove-Item -Recurse build"}}}
    res = adapt(payload, PathConfig(workspace_roots=(ws,)))
    assert any(q.action == "delete_recursive" for q in res.queries), res.queries
    d = decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home="c:/users/tester", package_dir=PKG)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-RECURSIVE-DEL"), d
    payload["toolCall"]["args"]["CommandLine"] = "Remove-Item -Recurse docs"
    d = decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home="c:/users/tester", package_dir=PKG)
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-DEL"), d


# --- round 2 (Astra and Hydrogen, item 5 round 1) -------------------------------------------------------------------

@pytest.mark.parametrize("tool,command", [
    ("Bash", 'rm "-rf" build'),  # Hydrogen 1: bash removes the quotes before rm sees the flag
    ("Bash", "rm '-r' build"),
    ("Bash", 'rm "--recursive" build'),
    ("PowerShell", "cmd /c rd/s /q build"),  # Hydrogen 2: a cmd switch attached to the command name
    ("PowerShell", "cmd /c rmdir/s/q build"),
    ("PowerShell", "cmd /c del/s build\\*.tmp"),
    ("PowerShell", "cmd /c erase/s build\\*.tmp"),
    ("PowerShell", "cmd /c erase /s build\\*.tmp"),  # Astra: erase /s
    ("PowerShell", "cmd /c RD /S /Q build"),
    ("PowerShell", 'cmd /c rd /s"build"'),  # Hydrogen 3
    ("PowerShell", "rm.exe --recursive build"),  # Hydrogen 7: GNU rm called by its file name
    ("PowerShell", "rm.exe -rfv build"),
    ("PowerShell", "cmd /c rm -rf build"),
])
def test_round2_recursive_forms_ask(env: dict[str, Path], tool: str, command: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-RECURSIVE-DEL"), (command, d)


@pytest.mark.parametrize("tool,command", [
    ("Bash", "rm -- -rf"),  # after `--` it is a file name
    ("Bash", 'rm "--" -rf'),  # round 3: the quoted terminator too
    ("PowerShell", "Remove-Item -- -r"),  # Hydrogen 4: `--` ends the parameters
    ("PowerShell", "Remove-Item -Path -r"),  # Hydrogen 4: the value of -Path
    ("PowerShell", "Remove-Item -LiteralPath -Recurse"),
    ("PowerShell", "Remove-Item -Recurse -WhatIf build"),  # Hydrogen 5: a dry run deletes nothing
    ("PowerShell", "Remove-Item -Recurse:0 build\\a.txt"),  # Astra: other false spellings
    ("PowerShell", "Remove-Item -Recurse:$False build\\a.txt"),
])
def test_round2_not_a_recursive_delete(env: dict[str, Path], tool: str, command: str) -> None:
    # no delete_recursive query (a delete whose only operand follows `--` keeps its older unknown-target deny)
    d = _cc(env, tool, command)
    assert not any(q.action == "delete_recursive" for q in d.queries), (command, d)
    assert d.rule_id != "ESC-RECURSIVE-DEL", (command, d)


@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "rm -rf .agents/skills/x", "force_ask", "ESC-INSTRUCTIONS-DEL"),  # instruction rule keeps its reason
    ("Bash", "rm -rf build .claude", "deny", "DENY-PROTECTED-DEL"),  # mixed targets: protected always wins
    ("Bash", "rm -rf .agents/skills/x .claude", "deny", "DENY-PROTECTED-DEL"),
    ("Bash", "rm -rf .claude build", "deny", "DENY-PROTECTED-DEL"),
    ("PowerShell", "Remove-Item -Recurse build, .claude", "deny", "DENY-PROTECTED-DEL"),
    # several statements: one decision; the first question of the highest kind is the one shown (documented)
    ("Bash", "rm -rf build; rm CLAUDE.md", "force_ask", "ESC-RECURSIVE-DEL"),
    ("Bash", "rm CLAUDE.md; rm -rf build", "force_ask", "ESC-INSTRUCTIONS-DEL"),
])
def test_round2_priority(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("script,decision,rule", [
    ("rm -rf .agents/skills/x\n", "force_ask", "ESC-SCRIPT-INSTRUCTIONS"),
    ("rm -rf .claude\n", "deny", "DENY-PROTECTED-DEL"),
])
def test_round2_priority_inside_a_script(env: dict[str, Path], script: str, decision: str, rule: str) -> None:
    (env["root"] / "tools" / "clean.sh").write_text(script, encoding="utf-8")
    d = _cc(env, "Bash", "bash tools/clean.sh")
    assert (d.decision, d.rule_id) == (decision, rule), d


DOC_DENY_LINE = "RULE DENY-RECURSIVE-DEL : EVERYONE cannot delete_recursive ON ANY -> deny ;"


def test_round2_documented_deny_line_parses_and_blocks(env: dict[str, Path]) -> None:
    # both reviewers: the reference's "block instead" line must be valid AGSL and must block
    ref = (REPO / "docs" / "AGSL_REFERENCE.md").read_text(encoding="utf-8")
    assert DOC_DENY_LINE in ref
    report = policy_support(DOC_DENY_LINE + "\n")
    assert report.ok and report.warnings == (), report
    cc_rules = BUNDLED_POLICY.read_text(encoding="utf-8").replace(
        "RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;", DOC_DENY_LINE)
    assert DOC_DENY_LINE in cc_rules
    (env["root"] / ".claude" / "rge.agsl").write_text(cc_rules, encoding="utf-8")
    d = _cc(env, "Bash", "rm -rf build")
    assert (d.decision, d.rule_id) == ("deny", "DENY-RECURSIVE-DEL"), d


# --- round 3 (Astra round 2: dry run only on positive evidence; final decisions pinned, same as b5aa7e5) ------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "rm -- -rf", "deny", "DENY-PROTECTED-DEL"),  # older unknown-target deny (b5aa7e5 the same)
    ("Bash", 'rm "--" -rf', "allow", None),
    ("PowerShell", "Remove-Item -- -r", "deny", "DENY-PROTECTED-DEL"),  # older unknown-target deny
    ("PowerShell", "Remove-Item -Path -r", "allow", None),
    ("PowerShell", "Remove-Item -LiteralPath -Recurse", "allow", None),
    ("PowerShell", "Remove-Item -Recurse -WhatIf build", "allow", None),
    ("PowerShell", "Remove-Item -Recurse -WhatIf:$true build", "allow", None),
    ("PowerShell", "Remove-Item -Recurse -WhatIf:1 build", "allow", None),
    ("PowerShell", "Remove-Item -Recurse -wi build", "deny", "DENY-PROTECTED-DEL"),  # older: -wi is not read as a switch
    ("PowerShell", "Remove-Item -Recurse -WhatIf:$x build", "force_ask", "ESC-RECURSIVE-DEL"),  # unknown: not a dry run
    ("PowerShell", "Remove-Item -Recurse -WhatIf:$false build", "force_ask", "ESC-RECURSIVE-DEL"),
    ("PowerShell", "Remove-Item -Recurse:0 build\\a.txt", "allow", None),
    ("PowerShell", "Remove-Item -Recurse:$False build\\a.txt", "allow", None),
])
def test_round3_final_decisions(env: dict[str, Path], tool: str, command: str, decision: str,
                                rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_round3_wi_alias_is_a_dry_run() -> None:
    from rge.agy.adapter import _recursive_delete
    assert _recursive_delete("remove-item", ["-Recurse", "-wi", "build"], "ps") is False
    assert _recursive_delete("remove-item", ["-Recurse", "-WhatIf:$x", "build"], "ps") is True


@pytest.mark.parametrize("command,targets", [
    ("cmd /c rd/s /q build", ["build"]),  # Astra: the split also gives the target-specific delete
    ("cmd /c rmdir/s/q build", ["build"]),
    ("cmd /c del/s build\\*.tmp", ["build/_.tmp"]),
])
def test_round3_cmd_split_keeps_the_target(env: dict[str, Path], command: str, targets: list[str]) -> None:
    d = _cc(env, "PowerShell", command)
    got = [q.resource for q in d.queries if q.action == "delete_file"]
    assert all(t in got for t in targets) and any(q.action == "delete_recursive" for q in d.queries), (command, d)
