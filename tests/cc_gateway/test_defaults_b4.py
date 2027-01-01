"""Batch 4 items 3 and 4 on the Claude Code host (decided by Krishna 2026-12-14).

Item 3: commands built at run time (`run_command_opaque`) ask: ESC-OPAQUE in the bundled rules.
Item 4: agent self-configuration splits in two.
  - Instruction files ASK: CLAUDE.md (project root and .claude/), .agents/skills,
    ~/.claude/CLAUDE.md, ~/.agents/skills, .agents/skills.
  - What loads or configures RGE stays DENY: settings*.json, hooks.json, rge_hook.cmd, rge.agsl, ~/.rge, the RGE
    package, and every other file in those folders.
  - Writes into the deny set must not become asks (inline code, redirects, copies).
  - A custom rule file that does not know the new class still asks (built-in fallback), it never allows silently.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import os
import subprocess

import pytest

from rge.agy.hook import policy_support
from rge.agsl.parser import parse_policy
from rge.cc.hook import BUNDLED_POLICY, decide_cc

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")

# The bundled Claude Code rules as they were before batch 4 (a project copy of them stays valid after an upgrade).
OLD_CC_POLICY = """RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;
RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;
RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate ;
RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate ;
RULE ALLOW-SCRIPT-DOCS : EVERYONE can script_write ON DocsDir -> allow ;
RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;
RULE ESC-SCRIPT-UNINSPECTED : EVERYONE can script_uninspected ON ANY -> escalate ;
"""


@pytest.fixture
def env(tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "proj"
    for d in (".claude", ".agents/skills/x", "tools", "src"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (root / ".agents" / "skills" / "c.md").write_text("x", encoding="utf-8")
    (root / ".agents" / "skills" / "x" / "SKILL.md").write_text("x", encoding="utf-8")
    (root / "CLAUDE.md").write_text("x", encoding="utf-8")
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True, exist_ok=True)
    return {"root": root, "home": home}


def _decide(env: dict[str, Path], tool: str, policy_text: str | None = None, **ti: Any) -> Any:
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]),
               "tool_name": tool, "tool_input": ti}
    return decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW,
                     policy_text=policy_text)


def _path(env: dict[str, Path], base: str, rel: str) -> str:
    return PKG + "/" + rel if base == "pkg" else str(env[base] / rel)


# ---------------------------------------------------------------------------------------------------------------------
# Bundled rules
# ---------------------------------------------------------------------------------------------------------------------

EXPECTED_CC_RULES = [
    ("DENY-PROTECTED-WRITE", "cannot", "write_file", "Protected", "deny"),
    ("DENY-PROTECTED-DEL", "cannot", "delete_file", "Protected", "deny"),
    ("ESC-INSTRUCTIONS-WRITE", "can", "write_file", "AgentInstructions", "escalate"),
    ("ESC-INSTRUCTIONS-DEL", "can", "delete_file", "AgentInstructions", "escalate"),
    ("ESC-RECURSIVE-DEL", "can", "delete_recursive", "ANY", "escalate"),
    ("ESC-GIT-PUSH", "can", "git_push", "ANY", "escalate"),
    ("ESC-GIT-CLEAN", "can", "git_clean_force", "ANY", "escalate"),
    ("ESC-GIT-STASH", "can", "git_stash_push", "ANY", "escalate"),  # item 20
    ("ESC-GIT-RESET", "can", "git_reset_hard", "ANY", "escalate"),
    ("ESC-OPAQUE", "can", "run_command_opaque", "ANY", "escalate"),
    ("ALLOW-SCRIPT-DOCS", "can", "script_write", "DocsDir", "allow"),
    ("ESC-SCRIPT-PROTECTED", "can", "script_write", "Protected", "escalate"),
    ("ESC-SCRIPT-INSTRUCTIONS", "can", "script_write", "AgentInstructions", "escalate"),
    ("ESC-SCRIPT-UNINSPECTED", "can", "script_uninspected", "ANY", "escalate"),
]


def test_bundled_cc_rules_exactly() -> None:
    rules = parse_policy(BUNDLED_POLICY.read_text(encoding="utf-8"))
    assert [(r.id, r.verb, r.action, r.resource, r.effect) for r in rules] == EXPECTED_CC_RULES
    assert all(r.principal == "EVERYONE" and r.modifier is None for r in rules)


def test_bundled_cc_rules_are_hook_supported_without_warnings() -> None:
    report = policy_support(BUNDLED_POLICY.read_text(encoding="utf-8"))
    assert report.ok and report.warnings == (), report


# ---------------------------------------------------------------------------------------------------------------------
# Item 3: opaque commands
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool,command", [
    ("PowerShell", "Invoke-Expression $c"),
    ("PowerShell", "iex $c"),
    ("PowerShell", "powershell -EncodedCommand SQBFAFgA"),
    ("PowerShell", "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) | iex"),
    ("Bash", "powershell.exe -enc SQBFAFgA"),
])
def test_opaque_command_asks(env: dict[str, Path], tool: str, command: str) -> None:
    d = _decide(env, tool, command=command)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-OPAQUE"), d


def test_opaque_command_with_a_protected_delete_is_still_denied(env: dict[str, Path]) -> None:
    d = _decide(env, "PowerShell", command="iex $c; Remove-Item .claude/settings.json")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-DEL"), d


def test_bash_eval_is_only_a_coverage_note(env: dict[str, Path]) -> None:
    # documented limit (README): bash eval is reported as partial coverage, it does not ask
    d = _decide(env, "Bash", command='eval "$x"')
    assert d.decision == "allow" and d.coverage == "partial" and "eval" in d.coverage_reasons, d


# ---------------------------------------------------------------------------------------------------------------------
# Item 4: instruction files ask
# ---------------------------------------------------------------------------------------------------------------------

ASK_PATHS = [
    ("root", "CLAUDE.md"),
    ("root", "claude.md"),
    ("root", "sub/CLAUDE.md"),
    ("root", ".agents/skills/style.md"),
    ("root", ".agents/skills/x/SKILL.md"),
    ("root", ".agents/skills/y/scripts/run.py"),
    ("root", ".agents/skills/c.md"),
    ("root", "sub/.agents/skills/x/SKILL.md"),
    ("root", ".agents/skills/x/SKILL.md"),
]


@pytest.mark.parametrize("tool", ["Write", "Edit"])
@pytest.mark.parametrize("base,rel", ASK_PATHS)
def test_instruction_file_write_asks(env: dict[str, Path], tool: str, base: str, rel: str) -> None:
    d = _decide(env, tool, file_path=_path(env, base, rel))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), (rel, d)


DENY_PATHS = [
    ("root", ".claude/settings.json"),
    ("root", ".claude/settings.local.json"),
    ("root", ".claude/rge.agsl"),
    ("root", ".claude/hooks/notes.txt"),
    ("root", ".agents/skills/x/settings.json"),
    ("root", ".agents/skills/x/settings.local.json"),
    ("root", ".agents/skills/x/hooks.json"),
    ("root", ".agents/skills/x/rge.agsl"),
    ("root", ".agents/skills/x/rge_hook.cmd"),
    ("root", ".agents/skills/x/.claude/settings.json"),
    ("root", ".agents/skills/.claude/settings.json"),
    ("root", ".agents/hooks.json"),
    ("root", ".agents/rge_hook.cmd"),
    ("root", ".agents/rge.agsl"),
    ("root", ".agents/rules/a.md"),
    ("root", ".agent/skills/x/SKILL.md"),
    ("home", ".claude/settings.json"),
    ("home", ".claude/hooks/a.sh"),
    ("home", ".rge/config.txt"),
    ("pkg", "agy/hook.py"),
]


@pytest.mark.parametrize("base,rel", DENY_PATHS)
def test_rge_and_settings_files_stay_denied(env: dict[str, Path], base: str, rel: str) -> None:
    d = _decide(env, "Write", file_path=_path(env, base, rel))
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), (rel, d)


@pytest.mark.parametrize("command,decision,rule", [
    ("rm .agents/skills/c.md", "force_ask", "ESC-INSTRUCTIONS-DEL"),
    ("rm -r .agents/skills/x", "force_ask", "ESC-INSTRUCTIONS-DEL"),
    ("echo hi > CLAUDE.md", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
    ("cp src/a.md .agents/skills/a.md", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
    ("rm -rf .claude", "deny", "DENY-PROTECTED-DEL"),
    ("rm .claude/settings.json", "deny", "DENY-PROTECTED-DEL"),
    ("echo {} > .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),
    ("cp CLAUDE.md .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),
    ("mv .agents/skills/x/SKILL.md .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),
    # inline code that writes the deny set stays a deny (it must not drop to an ask)
    ("python -c \"open('.claude/settings.json','w').write('x')\"", "deny", "DENY-PROTECTED-WRITE"),
    ("python -c \"open('CLAUDE.md','w').write('x')\"", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
])
def test_shell_commands_on_agent_config(env: dict[str, Path], command: str, decision: str, rule: str) -> None:
    d = _decide(env, "Bash", command=command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_reading_instruction_and_settings_files_is_allowed(env: dict[str, Path]) -> None:
    for rel in ("CLAUDE.md", ".claude/settings.json", ".agents/skills/x/SKILL.md"):
        assert _decide(env, "Read", file_path=str(env["root"] / rel)).decision == "allow", rel
    assert _decide(env, "Bash", command="cat CLAUDE.md .claude/settings.json").decision == "allow"


@pytest.mark.parametrize("target,rule,evidence", [
    ("CLAUDE.md", "ESC-SCRIPT-INSTRUCTIONS", "tools/fix.py line 2: CLAUDE.md written by open()"),
    (".agents/skills/x/SKILL.md", "ESC-SCRIPT-INSTRUCTIONS", "tools/fix.py line 2: .agents/skills/x/SKILL.md"),
    # review H01: a script that surely writes the deny set is denied like the same write typed as a command
    (".claude/settings.json", "DENY-PROTECTED-WRITE", "tools/fix.py line 2: .claude/settings.json"),
])
def test_script_file_writes(env: dict[str, Path], target: str, rule: str, evidence: str) -> None:
    (env["root"] / "tools" / "fix.py").write_text(f"import os\nopen('{target}', 'w').write('x')\n", encoding="utf-8")
    d = _decide(env, "Bash", command="python tools/fix.py")
    want = "deny" if rule.startswith("DENY") else "force_ask"
    assert (d.decision, d.rule_id) == (want, rule), d
    assert evidence in d.detail, d.detail


def test_script_that_only_reads_claude_md_is_allowed(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "show.py").write_text("print(open('CLAUDE.md').read())\n", encoding="utf-8")
    assert _decide(env, "Bash", command="python tools/show.py").decision == "allow"


# ---------------------------------------------------------------------------------------------------------------------
# Custom rule files that do not know the new class
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool,ti", [
    ("Write", {"file_path": "CLAUDE.md"}),
    ("Write", {"file_path": ".agents/skills/x/SKILL.md"}),
    ("Bash", {"command": "rm .agents/skills/c.md"}),
])
def test_old_rule_file_still_asks_for_instruction_files(env: dict[str, Path], tool: str, ti: dict[str, str]) -> None:
    if "file_path" in ti:
        ti = {"file_path": str(env["root"] / ti["file_path"])}
    d = _decide(env, tool, policy_text=OLD_CC_POLICY, **ti)
    assert (d.decision, d.rule_id) == ("force_ask", "RGE-BUILTIN-INSTRUCTIONS"), d


def test_old_rule_file_still_denies_settings(env: dict[str, Path]) -> None:
    d = _decide(env, "Write", policy_text=OLD_CC_POLICY, file_path=str(env["root"] / ".claude" / "settings.json"))
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_custom_rule_can_deny_instruction_files(env: dict[str, Path]) -> None:
    text = OLD_CC_POLICY + "RULE DENY-INSTRUCTIONS : EVERYONE cannot write_file ON AgentInstructions -> deny ;\n"
    assert policy_support(text).warnings == ()
    d = _decide(env, "Write", policy_text=text, file_path=str(env["root"] / "CLAUDE.md"))
    assert (d.decision, d.rule_id) == ("deny", "DENY-INSTRUCTIONS"), d


# ---------------------------------------------------------------------------------------------------------------------
# Review round 1 (dev/B4/items34_review_results.md)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name,code,decision,rule", [
    # an unproven use of a protected value still asks (it may only be read)
    ("pass.py", "import helper\nhelper.go('.claude/settings.json')\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("wt.py", "from pathlib import Path\nPath('.claude/settings.json').write_text('x')\n", "deny", "DENY-PROTECTED-WRITE"),
    ("rm.py", "import shutil\nshutil.rmtree('.claude')\n", "deny", "DENY-PROTECTED-DEL"),  # round 3 F10: a delete
    # os.remove is not one of the script reader's sure writers (open for writing, os.open, Path writers, rmtree,
    # move, copytree, rename): it is an unknown call, so it asks
    ("del.py", "import os\nos.remove('.claude/settings.json')\n", "deny", "DENY-PROTECTED-DEL"),  # round 4 H15
    ("fix.sh", "echo '{}' > .claude/settings.json\n", "deny", "DENY-PROTECTED-WRITE"),
    ("fix.sh", "rm .claude/settings.local.json\n", "deny", "DENY-PROTECTED-DEL"),
    ("fix.sh", "echo x > CLAUDE.md\n", "force_ask", "ESC-SCRIPT-INSTRUCTIONS"),
])
def test_script_file_writes_by_kind(env: dict[str, Path], name: str, code: str, decision: str, rule: str) -> None:
    (env["root"] / "tools" / name).write_text(code, encoding="utf-8")
    runner = "bash" if name.endswith(".sh") else "python"
    d = _decide(env, "Bash", command=f"{runner} tools/{name}")
    assert (d.decision, d.rule_id) == (decision, rule), d
    assert f"tools/{name} line" in d.detail, d.detail


def test_project_wide_walk_still_asks_and_reaches_instruction_files(env: dict[str, Path]) -> None:
    code = "from pathlib import Path\nfor p in Path('.').rglob('*.md'):\n    p.write_text('x')\n"
    (env["root"] / "tools" / "walk.py").write_text(code, encoding="utf-8")
    d = _decide(env, "Bash", command="python tools/walk.py")
    assert d.decision == "force_ask", d
    assert any(q.action == "script_write" and q.resource == "AgentInstructions" for q in d.queries), d.queries


@pytest.mark.parametrize("rel", ["proj/CLAUDE.md", "notes/CLAUDE.md", "proj/sub/claude.md"])
def test_nested_claude_md_asks(env: dict[str, Path], rel: str) -> None:
    (env["root"] / "proj" / ".git").mkdir(parents=True, exist_ok=True)
    d = _decide(env, "Write", file_path=str(env["root"] / rel))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("command", [
    "'docs/a.md', '.claude/settings.json' | Remove-Item",
    "'.agents/skills/x/SKILL.md', '.claude/settings.json' | Remove-Item",
    "('.agents/skills/x/SKILL.md', '.claude/settings.json') | Remove-Item",
    "'CLAUDE.md', '.claude/settings.json' | Remove-Item",
])
def test_piped_literal_list_keeps_the_protected_target(env: dict[str, Path], command: str) -> None:
    d = _decide(env, "PowerShell", command=command)
    assert d.decision == "deny" and d.rule_id.startswith("DENY-PROTECTED"), d


@pytest.mark.parametrize("tool,command", [
    ("Bash", "rg FromBase64String src"),
    ("Bash", "grep -rn FromBase64String src"),
    ("PowerShell", "Select-String -Pattern FromBase64String -Path src/a.ps1"),
    ("PowerShell", "git grep FromBase64String"),
])
def test_searching_for_the_word_frombase64string_is_not_opaque(env: dict[str, Path], tool: str, command: str) -> None:
    assert _decide(env, tool, command=command).decision == "allow"


def test_home_as_session_root_uses_the_home_rules(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True, exist_ok=True)
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(home), "tool_name": "Write",
               "tool_input": {"file_path": str(home / ".agents" / "skills" / "a.md")}}
    d = decide_cc(payload, session_root=str(home), home=str(home), package_dir=PKG, now=NOW)
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d
    for name, want in ((".claude/CLAUDE.md", "allow"), (".claude/skills/a.md", "allow"), (".claude/settings.json", "deny")):
        payload["tool_input"] = {"file_path": str(home / name)}
        assert decide_cc(payload, session_root=str(home), home=str(home), package_dir=PKG, now=NOW).decision == want, name


def test_matching_allow_rule_turns_off_the_builtin_ask(env: dict[str, Path]) -> None:
    # the fallback covers only queries no rule matches (README); an explicit allow wins
    text = OLD_CC_POLICY + "RULE ALLOW-ALL-WRITES : EVERYONE can write_file ON AgentInstructions -> allow ;\n"
    d = _decide(env, "Write", policy_text=text, file_path=str(env["root"] / "CLAUDE.md"))
    assert d.decision == "allow", d


# ---------------------------------------------------------------------------------------------------------------------
# Review round 1, Hydrogen (dev/B4/items34_review_results.md)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "cp tools/settings.json .agents/skills/x/",
    "mv tools/rge.agsl .agents/skills/",
    "cp tools/hooks.json .agents/skills/",
])
def test_copy_of_a_config_file_name_into_an_instruction_folder_is_denied(env: dict[str, Path], command: str) -> None:
    for n in ("settings.json", "rge.agsl", "hooks.json"):
        (env["root"] / "tools" / n).write_text("{}", encoding="utf-8")
    d = _decide(env, "Bash", command=command)
    assert d.decision == "deny" and d.rule_id == "DENY-PROTECTED-WRITE", d


@pytest.mark.parametrize("command", [
    "python -c \"from pathlib import Path; (Path('.agents/skills') / '..' / 'settings.json').write_text('x')\"",
    "python -c \"open('.agents/skills' + '/../settings.json', 'w').write('x')\"",
    "node -e \"require('fs').writeFileSync('.agents/skills' + '/../hooks.json', 'x')\"",
])
def test_inline_code_cannot_climb_out_of_an_instruction_folder(env: dict[str, Path], command: str) -> None:
    d = _decide(env, "Bash", command=command)
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("command", [
    "@'\nInvoke-Expression $c\n'@ | powershell -Command -",
    "@'\nRemove-Item .claude/settings.json\n'@ | powershell -Command -",
])
def test_here_string_piped_into_powershell_stdin_is_read(env: dict[str, Path], command: str) -> None:
    d = _decide(env, "PowerShell", command=command)
    assert d.decision in ("force_ask", "deny") and d.rule_id in ("ESC-OPAQUE", "DENY-PROTECTED-DEL"), d
    if "Remove-Item" in command:
        assert d.decision == "deny", d


@pytest.mark.parametrize("command", ["powershell /enc SQBFAFgA", "powershell /EncodedCommand SQBFAFgA"])
def test_slash_encoded_command_is_opaque(env: dict[str, Path], command: str) -> None:
    assert (_decide(env, "PowerShell", command=command).rule_id) == "ESC-OPAQUE"


@pytest.mark.parametrize("tool,key", [("MultiEdit", "file_path"), ("NotebookEdit", "notebook_path")])
def test_other_edit_tools_follow_the_split(env: dict[str, Path], tool: str, key: str) -> None:
    d = _decide(env, tool, **{key: str(env["root"] / "CLAUDE.md")})
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d
    d = _decide(env, tool, **{key: str(env["root"] / ".claude" / "settings.json")})
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("command,decision", [
    ("Set-Content CLAUDE.md x", "force_ask"),
    ("Set-Content .claude\\settings.json x", "deny"),
    ("Set-Content .agents\\skills\\x\\SKILL.md x", "force_ask"),
])
def test_powershell_writes_follow_the_split(env: dict[str, Path], command: str, decision: str) -> None:
    assert _decide(env, "PowerShell", command=command).decision == decision


@pytest.mark.parametrize("rel,decision", [
    (".agents/skills/../settings.json", "deny"),
    (".agents/skills/x/../../settings.json", "deny"),
    (".claude/settings.json.", "deny"),
    (".claude/settings.json ", "deny"),
    (".claude/settings.json:stream", "deny"),
    (".CLAUDE/Settings.JSON", "deny"),
    ("Claude.MD", "force_ask"),
    ("CLAUDE.md:stream", "force_ask"),
    ("src/../CLAUDE.md", "force_ask"),
])
def test_path_spellings(env: dict[str, Path], rel: str, decision: str) -> None:
    assert _decide(env, "Write", file_path=str(env["root"]) + "/" + rel).decision == decision, rel


def test_long_path_prefix(env: dict[str, Path]) -> None:
    long = "\\\\?\\" + str(env["root"]) + "\\.claude\\settings.json"
    assert _decide(env, "Write", file_path=long).decision == "deny"


def _junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        pytest.skip("junctions are Windows-only")
    link.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"mklink /J failed: {r.stdout} {r.stderr}")


def test_junction_inside_skills_to_the_claude_folder_stays_denied(env: dict[str, Path]) -> None:
    _junction(env["root"] / ".agents" / "skills" / "up", env["root"] / ".claude")
    d = _decide(env, "Write", file_path=str(env["root"] / ".agents" / "skills" / "up" / "settings.local.json"))
    assert d.decision == "deny", d
    d = _decide(env, "Write", file_path=str(env["root"] / ".agents" / "skills" / "up" / "agents" / "a.md"))
    assert d.decision == "deny", d


def test_junction_inside_skills_to_the_package_stays_denied(env: dict[str, Path]) -> None:
    _junction(env["root"] / ".agents" / "skills" / "pkg", Path(PKG))
    d = _decide(env, "Write", file_path=str(env["root"] / ".agents" / "skills" / "pkg" / "x.py"))
    assert d.decision == "deny", d


def test_junction_from_a_project_folder_into_skills_is_not_an_instruction(env: dict[str, Path]) -> None:
    # resolved and lexical path must both be instruction locations; otherwise the protected class stays
    _junction(env["root"] / "src" / "sk", env["root"] / ".agents" / "skills")
    assert _decide(env, "Write", file_path=str(env["root"] / "src" / "sk" / "x" / "SKILL.md")).decision == "deny"


def test_home_as_session_root_keeps_home_agents_skills_denied(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".agents" / "skills" / "x").mkdir(parents=True, exist_ok=True)
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(home), "tool_name": "Write",
               "tool_input": {"file_path": str(home / ".agents" / "skills" / "x" / "SKILL.md")}}
    d = decide_cc(payload, session_root=str(home), home=str(home), package_dir=PKG, now=NOW)
    assert d.decision == "deny", d


def test_old_rule_file_asks_for_a_script_writing_instruction_files(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "fix.py").write_text("open('CLAUDE.md', 'w').write('x')\n", encoding="utf-8")
    d = _decide(env, "Bash", policy_text=OLD_CC_POLICY, command="python tools/fix.py")
    assert (d.decision, d.rule_id) == ("force_ask", "RGE-BUILTIN-SCRIPT"), d


# ---------------------------------------------------------------------------------------------------------------------
# Review round 2 (re-check)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rel", ["docs/CLAUDE.md", "docs/sub/CLAUDE.md"])
def test_claude_md_under_docs_asks(env: dict[str, Path], rel: str) -> None:
    d = _decide(env, "Write", file_path=str(env["root"] / rel))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("rel", [
    ".agent/private/.agents/skills/x/SKILL.md",
    ".claude/agents/reviewer/.agents/skills/x.txt",
    ".agents/skills/x/.agents/skills/a.md",
])
def test_instruction_folder_nested_in_another_agent_folder_stays_denied(env: dict[str, Path], rel: str) -> None:
    assert _decide(env, "Write", file_path=str(env["root"] / rel)).decision == "deny", rel


def test_worktree_instruction_files_still_ask(env: dict[str, Path]) -> None:
    rel = ".claude/worktrees/w1/.agents/skills/x/SKILL.md"
    d = _decide(env, "Write", file_path=str(env["root"] / rel))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


def test_home_nested_agent_folders_stay_denied(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(home), "tool_name": "Write",
               "tool_input": {"file_path": str(home / ".claude" / "agents" / "x" / ".agents" / "skills" / "a.md")}}
    assert decide_cc(payload, session_root=str(home), home=str(home), package_dir=PKG, now=NOW).decision == "deny"


def test_lister_pipeline_keeps_every_operand(env: dict[str, Path]) -> None:
    d = _decide(env, "PowerShell", command="Get-Item CLAUDE.md, .claude/settings.json | Remove-Item")
    assert d.decision == "deny", d


@pytest.mark.parametrize("command", [
    "cp -t .claude tools/settings.json",
    "cp --target-directory=.claude tools/settings.json",
    "cp -t .claude/hooks tools/x.json",
    "mv -t .agents/skills/x tools/settings.json",
])
def test_gnu_target_directory_is_the_destination(env: dict[str, Path], command: str) -> None:
    (env["root"] / "tools" / "x.json").write_text("{}", encoding="utf-8")
    (env["root"] / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    d = _decide(env, "Bash", command=command)
    assert d.decision == "deny", (command, d)


def test_git_mv_into_an_instruction_folder_checks_the_child(env: dict[str, Path]) -> None:
    d = _decide(env, "Bash", command="git mv tools/settings.json .agents/skills/x/")
    assert d.decision == "deny", d


def test_quoted_stdin_dash_is_read(env: dict[str, Path]) -> None:
    d = _decide(env, "PowerShell", command="@'\nRemove-Item .claude/settings.json\n'@ | powershell -Command '-'")
    assert d.decision == "deny", d


def test_custom_policy_with_only_a_script_rule_still_asks_for_a_sure_script_write(env: dict[str, Path]) -> None:
    text = "RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;\n"
    (env["root"] / "tools" / "fix.py").write_text("open('.claude/settings.json', 'w').write('x')\n", encoding="utf-8")
    d = _decide(env, "Bash", policy_text=text, command="python tools/fix.py")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-PROTECTED"), d


def test_copy_onto_an_existing_file_in_an_instruction_folder_asks(env: dict[str, Path]) -> None:
    (env["root"] / ".agents" / "skills" / "example.md").write_text("x", encoding="utf-8")
    (env["root"] / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    d = _decide(env, "Bash", command="cp tools/settings.json .agents/skills/example.md")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("command", ["cp tools/CLAUDE.md fixdir_b4/", "cp tools/CLAUDE.md fixdir_b4"])
def test_copy_of_claude_md_into_a_project_folder_asks(env: dict[str, Path], command: str) -> None:
    # round 4 L03/H01: the folder exists only under the project, not under the test process's working folder
    (env["root"] / "fixdir_b4").mkdir()
    (env["root"] / "tools" / "CLAUDE.md").write_text("x", encoding="utf-8")
    d = _decide(env, "Bash", command=command)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), (command, d)


def test_copytree_source_is_only_read(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "bk.py").write_text("import shutil\nshutil.copytree('.claude', 'backup')\n", encoding="utf-8")
    assert _decide(env, "Bash", command="python tools/bk.py").decision != "deny"


@pytest.mark.parametrize("command", [
    "uv run powershell -EncodedCommand SQBFAFgA",
    "uv run pwsh -enc SQBFAFgA",
])
def test_opaque_command_behind_a_runner_asks(env: dict[str, Path], command: str) -> None:
    assert _decide(env, "Bash", command=command).rule_id == "ESC-OPAQUE"


def test_claude_md_symlink_keeps_its_name(env: dict[str, Path]) -> None:
    target = env["root"] / "src" / "instructions.md"
    target.write_text("x", encoding="utf-8")
    link = env["root"] / "sub" / "CLAUDE.md"
    link.parent.mkdir()
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"symlink not allowed: {exc}")
    d = _decide(env, "Edit", file_path=str(link))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("command,decision", [
    ("'CLAUDE.md', '.claude/settings.json' | ForEach-Object { Get-Content -LiteralPath $_ }", "allow"),
    ("Get-ChildItem docs, .claude | Select-Object Name", "allow"),
    ("'.claude/settings.json', 'docs/a.md' | Remove-Item", "deny"),
    ("'docs/a.md', '.claude/settings.json' | ForEach-Object { Remove-Item $_ }", "deny"),
    ("Get-ChildItem docs, .claude | Remove-Item -Recurse", "deny"),
    ("'docs/a.md', '.claude/settings.json' | Set-Content -Value x", "deny"),
])
def test_listed_pipeline_items_are_followed_by_what_consumes_them(env: dict[str, Path], command: str,
                                                                  decision: str) -> None:
    # review round 2 M01: reading a mixed list stays allowed; writing or deleting reaches every listed item
    assert _decide(env, "PowerShell", command=command).decision == decision, command



# ---------------------------------------------------------------------------------------------------------------------
# Review round 3 (Hydrogen re-check)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command,decision", [
    ("'Remove-Item .claude/settings.json' | powershell -Command -", "deny"),
    ("@'\nRemove-Item .claude/settings.json\n'@ | powershell -Command - -NoLogo", "deny"),
    ("Get-Content tools/evil.ps1 | powershell -Command -", "force_ask"),
])
def test_text_sent_to_powershell_stdin(env: dict[str, Path], command: str, decision: str) -> None:
    (env["root"] / "tools" / "evil.ps1").write_text("Remove-Item .claude/settings.json\n", encoding="utf-8")
    assert _decide(env, "PowerShell", command=command).decision == decision, command


@pytest.mark.parametrize("code,decision", [
    ('root = "."\nopen(f"{root}/.claude/settings.json", "w").write("x")\n', "deny"),
    ('import os\nopen(os.environ["X"] + "/.claude/settings.json", "w").write("x")\n', "force_ask"),
    ('import os\nopen(os.environ["X"] + "/docs/.claude/settings.json", "w").write("x")\n', "force_ask"),
    ('import os\nopen(os.environ["X"] + "/CLAUDE.md", "w").write("x")\n', "force_ask"),
])
def test_script_path_behind_an_unknown_prefix(env: dict[str, Path], code: str, decision: str) -> None:
    (env["root"] / "tools" / "fs.py").write_text(code, encoding="utf-8")
    assert _decide(env, "Bash", command="python tools/fs.py").decision == decision, code


def test_inline_path_behind_an_unknown_prefix_asks(env: dict[str, Path]) -> None:
    cmd = "python -c \"import os; open(os.environ['R'] + '/.claude/settings.json', 'w').write('x')\""
    assert _decide(env, "Bash", command=cmd).decision in ("force_ask", "deny")


@pytest.mark.parametrize("command,rule", [
    ("powershell /Command \"Invoke-Expression $c\"", "ESC-OPAQUE"),
    ("powershell /Command \"Remove-Item -Recurse .claude\"", "DENY-PROTECTED-DEL"),
    ("powershell /Command \"Set-Content CLAUDE.md x\"", "ESC-INSTRUCTIONS-WRITE"),
    ("Invoke-Expression -Command 'Remove-Item .claude/settings.json'", "DENY-PROTECTED-DEL"),
    ("powershell -EncodedCommand:SQBFAFgA", "ESC-OPAQUE"),
])
def test_more_powershell_spellings(env: dict[str, Path], command: str, rule: str) -> None:
    assert _decide(env, "PowerShell", command=command).rule_id == rule, command


def test_sure_unlink_in_a_script_is_a_delete(env: dict[str, Path]) -> None:
    code = "from pathlib import Path\nPath('.claude/settings.json').unlink()\n"
    (env["root"] / "tools" / "rmcfg.py").write_text(code, encoding="utf-8")
    d = _decide(env, "Bash", command="python tools/rmcfg.py")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-DEL"), d


@pytest.mark.parametrize("command", [
    "robocopy tools .agents/skills/x settings.json",
    "Copy-Item @('tools/settings.json') .agents/skills/x/",
    "'tools/settings.json' | Copy-Item -Destination .agents/skills/x/",
])
def test_more_copies_of_a_config_name_into_an_instruction_folder(env: dict[str, Path], command: str) -> None:
    (env["root"] / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    assert _decide(env, "PowerShell", command=command).decision == "deny", command


@pytest.mark.parametrize("rel,decision", [
    (".claude/worktrees/w1/CLAUDE.md", "force_ask"),
    (".claude/worktrees/w1/.claude/settings.json", "deny"),
])
def test_worktree_files(env: dict[str, Path], rel: str, decision: str) -> None:
    assert _decide(env, "Write", file_path=str(env["root"] / rel)).decision == decision, rel


def test_old_rule_file_allows_opaque_commands(env: dict[str, Path]) -> None:
    assert _decide(env, "PowerShell", policy_text=OLD_CC_POLICY, command="Invoke-Expression $c").decision == "allow"



# ---------------------------------------------------------------------------------------------------------------------
# Review round 4 (final review, Astra)
# ---------------------------------------------------------------------------------------------------------------------


def test_folder_check_uses_the_command_folder_not_the_process_folder(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    d = _decide(env, "Bash", command="cp tools/settings.json .agents/skills/x")
    assert d.decision == "deny", d


def test_unc_destination_is_not_probed(env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    import rge.agy.adapter as adapter_mod

    seen: list[str] = []
    real = adapter_mod.os.path.isdir
    # 4b (Astra A24): a remote path is answered here, never passed on to the real probe
    monkeypatch.setattr(adapter_mod.os.path, "isdir", lambda p: seen.append(str(p)) or (
        False if str(p).replace("\\", "/").startswith("//") else real(p)))
    _decide(env, "Bash", command="cp tools/a.txt //server/share/folder")
    assert not any(x.replace("\\", "/").startswith("//") for x in seen), seen


@pytest.mark.parametrize("command,decision", [
    ("'hello' | powershell -File tools/fix.ps1", "deny"),
    ("'Write-Output x' | powershell -Command - > .claude/settings.json", "deny"),
    ("('Set-Content .claude/settings.json x') | powershell -Command -", "deny"),
    ("Get-Item .claude/settings.json | Rename-Item -NewName backup.json", "deny"),
    ("foreach ($p in Get-Item CLAUDE.md, .claude/settings.json) { Remove-Item $p }", "deny"),
    ("Set-Content CLAUDE.md, .claude/settings.json x", "deny"),
    ("'tools/a.txt', 'tools/settings.json' | Copy-Item -Destination .agents/skills/x/", "deny"),
])
def test_more_powershell_pipelines(env: dict[str, Path], command: str, decision: str) -> None:
    (env["root"] / "tools" / "fix.ps1").write_text("Remove-Item .claude/settings.json\n", encoding="utf-8")
    (env["root"] / "tools" / "a.txt").write_text("x", encoding="utf-8")
    (env["root"] / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    assert _decide(env, "PowerShell", command=command).decision == decision, command


def test_pipeline_list_longer_than_followed_asks_at_least(env: dict[str, Path]) -> None:
    items = ", ".join(f"'docs/a{i}.md'" for i in range(20)) + ", '.claude/settings.json'"
    d = _decide(env, "PowerShell", command=items + " | Remove-Item")  # 4b: the protected item is followed first
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-DEL"), d


@pytest.mark.parametrize("command,decision", [
    ("python -c \"from pathlib import Path; (Path('.agents/skills/x') / 'settings.json').write_text('x')\"", "deny"),
    ("python -c \"open('CLAUDE.md','w').write('See the parent directory')\"", "force_ask"),
    ("python -c \"open('docs/a.md','w'); open('docs/CLAUDE.md','w')\"", "force_ask"),
    ("cp tools/CLAUDE.md docs/", "force_ask"),
    ("uv run rg FromBase64String src", "allow"),
])
def test_more_inline_and_copy_forms(env: dict[str, Path], command: str, decision: str) -> None:
    (env["root"] / "tools" / "CLAUDE.md").write_text("x", encoding="utf-8")
    (env["root"] / "docs").mkdir(exist_ok=True)
    assert _decide(env, "Bash", command=command).decision == decision, command


@pytest.mark.parametrize("code,decision,rule", [
    ("mode = 'r'\nprint(open('.claude/settings.json', mode).read())\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("open(file='.claude/settings.json', mode='w').close()\n", "deny", "DENY-PROTECTED-WRITE"),
    ("import os\nos.remove('.claude/settings.json')\n", "deny", "DENY-PROTECTED-DEL"),
    ("import os\nos.unlink('.claude/settings.json')\n", "deny", "DENY-PROTECTED-DEL"),
])
def test_sure_writer_list(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    (env["root"] / "tools" / "sw.py").write_text(code, encoding="utf-8")
    d = _decide(env, "Bash", command="python tools/sw.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_more_findings_than_the_reader_keeps_asks(env: dict[str, Path]) -> None:
    code = "open('.claude/settings.json', 'w').write('x')\n" + "".join(
        f"open('docs/a{i}.md', 'w').write('x')\n" for i in range(210))
    (env["root"] / "tools" / "many.py").write_text(code, encoding="utf-8")
    d = _decide(env, "Bash", command="python tools/many.py")  # 4b (R5-A7/A11): kept at the cap, denied
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d



# ---------------------------------------------------------------------------------------------------------------------
# Review round 5 (Hydrogen final review)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool,command", [
    ("PowerShell", "echo 'Remove-Item .claude/settings.json' | powershell -Command -"),
    ("PowerShell", "Write-Output 'Remove-Item .claude/settings.json' | pwsh -Command -"),
    ("Bash", "echo 'rm .claude/settings.json' | bash"),
])
def test_echoed_text_sent_to_a_shell_is_read(env: dict[str, Path], tool: str, command: str) -> None:
    assert _decide(env, tool, command=command).decision == "deny", command


@pytest.mark.parametrize("command", ['powershell -Command:"Invoke-Expression $c"', 'powershell /Command:"iex $c"'])
def test_colon_command_form_is_not_a_silent_allow(env: dict[str, Path], command: str) -> None:
    assert _decide(env, "PowerShell", command=command).decision == "force_ask", command  # 4b (R5-A11)


def test_quoted_target_directory_keeps_its_name(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "CLAUDE.md").write_text("x", encoding="utf-8")
    (env["root"] / "fixdir_b4").mkdir()
    d = _decide(env, "Bash", command='cp -t "fixdir_b4" tools/CLAUDE.md')
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d
    assert any(q.resource == "fixdir_b4/claude.md" for q in d.queries), d.queries

