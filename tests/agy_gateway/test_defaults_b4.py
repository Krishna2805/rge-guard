"""Batch 4 items 3 and 4 on the Antigravity host (decided by Krishna 2026-12-14).

Item 3: ESC-OPAQUE (`run_command_opaque` -> escalate) in the bundled rules and in the `rge init` template.
Item 4: `.agents/skills` asks (instruction files); the rest of `.agents` / `.agent` stays denied. Claude Code's
settings, hooks and rules in `.claude` are protected here too; the rest of it and a CLAUDE.md are plain files.
An existing project keeps its old `.agents/rge.agsl` (`rge init --force` does not replace it): instruction files
still ask there (built-in fallback), and opaque commands stay allowed until the rule line is added by hand.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide, policy_support
from rge.agy.install import DEFAULT_POLICY_TEMPLATE, install
from rge.agy.paths import PathConfig, ResourceClass, classify_path
from tests.docs_rules import DOCS_RULES

REPO = Path(__file__).resolve().parents[2]
BUNDLED = REPO / "src" / "rge" / "agy" / "policies" / "agy.agsl"
WS = "c:/files/coding/agy-b4"
HOME = "c:/users/tester"
PKG = str(REPO / "src" / "rge")
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)

# The `rge init` template as written before batch 4 (what existing projects still have).
OLD_TEMPLATE = """RULE DENY-DOCS-WRITE : EVERYONE cannot write_file ON DocsDir -> deny ;
RULE DENY-DOCS-DEL : EVERYONE cannot delete_file ON DocsDir -> deny ;
RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;
RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;
RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate UNLESS APPROVED BY Supervisor ;
RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate UNLESS APPROVED BY Supervisor ;
RULE ESC-SEND-INPUT : EVERYONE can send_input ON ANY -> escalate ;
RULE ESC-SCRIPT-DOCS : EVERYONE can script_write ON DocsDir -> escalate ;
RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;
RULE ESC-SCRIPT-UNINSPECTED : EVERYONE can script_uninspected ON ANY -> escalate ;
"""

NEW_RULE_LINES = (
    "RULE ESC-INSTRUCTIONS-WRITE : EVERYONE can write_file ON AgentInstructions -> escalate ;",
    "RULE ESC-INSTRUCTIONS-DEL : EVERYONE can delete_file ON AgentInstructions -> escalate ;",
    "RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;",
    "RULE ESC-SCRIPT-INSTRUCTIONS : EVERYONE can script_write ON AgentInstructions -> escalate ;",
)


def _payload(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"workspacePaths": [WS], "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/b4",
            "toolCall": {"name": tool, "args": args}}


def _decide(tool: str, args: dict[str, Any], policy: str = DOCS_RULES) -> Any:
    return decide(_payload(tool, args), policy, NOW, home=HOME, package_dir=PKG)


def _cmd(command: str, policy: str = DOCS_RULES) -> Any:
    return _decide("run_command", {"CommandLine": command}, policy)


# ---------------------------------------------------------------------------------------------------------------------
# Rule files
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("source", ["bundled", "template"])
@pytest.mark.parametrize("line", NEW_RULE_LINES)
def test_new_rules_in_bundled_file_and_template(source: str, line: str) -> None:
    text = BUNDLED.read_text(encoding="utf-8") if source == "bundled" else DEFAULT_POLICY_TEMPLATE
    assert line in text.splitlines()


@pytest.mark.parametrize("source", ["bundled", "template"])
def test_default_rules_are_supported_without_warnings(source: str) -> None:
    text = BUNDLED.read_text(encoding="utf-8") if source == "bundled" else DEFAULT_POLICY_TEMPLATE
    report = policy_support(text)
    assert report.ok and report.warnings == (), report


def test_init_writes_the_new_rules_into_a_new_project(tmp_path: Path) -> None:
    rc = install(tmp_path, python_exe=__import__("sys").executable, stdout=io.StringIO(), stderr=io.StringIO())
    assert rc == 0
    text = (tmp_path / ".agents" / "rge.agsl").read_text(encoding="utf-8")
    for line in NEW_RULE_LINES:
        assert line in text.splitlines()


def test_init_force_keeps_an_existing_rule_file(tmp_path: Path) -> None:
    # why the README tells existing projects to add the lines by hand
    out = io.StringIO()
    assert install(tmp_path, python_exe=__import__("sys").executable, stdout=out, stderr=io.StringIO()) == 0
    agsl = tmp_path / ".agents" / "rge.agsl"
    agsl.write_text(OLD_TEMPLATE, encoding="utf-8")
    out = io.StringIO()
    assert install(tmp_path, force=True, python_exe=__import__("sys").executable, stdout=out,
                   stderr=io.StringIO()) == 0
    assert agsl.read_text(encoding="utf-8") == OLD_TEMPLATE
    assert "kept existing policy" in out.getvalue()


# ---------------------------------------------------------------------------------------------------------------------
# Item 3: opaque commands
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "Invoke-Expression $c",
    "iex $c",
    "powershell -EncodedCommand SQBFAFgA",
    "pwsh -enc SQBFAFgA",
    "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) | iex",
])
def test_opaque_command_asks(command: str) -> None:
    d = _cmd(command)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-OPAQUE"), d


def test_opaque_command_with_a_docs_delete_is_still_denied() -> None:
    d = _cmd(r"iex $c; Remove-Item docs\a.md")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-DEL"), d


def test_old_rule_file_allows_opaque_commands() -> None:
    # documents the upgrade step: without the new line an existing project keeps allowing them
    assert _cmd("Invoke-Expression $c", OLD_TEMPLATE).decision == "allow"


# ---------------------------------------------------------------------------------------------------------------------
# Item 4: .agents/skills asks; the rest of .agents stays denied
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rel", [".agents/skills/x/SKILL.md", ".agents/skills/x/scripts/run.py", ".agents/skills/new"])
def test_agents_skills_write_asks(rel: str) -> None:
    d = _decide("write_to_file", {"TargetFile": f"{WS}/{rel}", "CodeContent": "x"})
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("rel", [
    ".agents/hooks.json", ".agents/rge_hook.cmd", ".agents/rge.agsl", ".agents/rules/a.md", ".agents/workflows/w.md",
    ".agents/skills/x/hooks.json", ".agents/skills/x/rge.agsl", ".agents/skills/x/.agents/hooks.json",
    ".agent/skills/x/SKILL.md", f"{HOME}/.agents/skills/x/SKILL.md",
])
def test_rest_of_agents_folder_stays_denied(rel: str) -> None:
    target = rel if rel.startswith("c:/") else f"{WS}/{rel}"
    d = _decide("write_to_file", {"TargetFile": target, "CodeContent": "x"})
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), (rel, d)


@pytest.mark.parametrize("rel,want", [("CLAUDE.md", "allow"), (".claude/skills/x/SKILL.md", "allow"), (".claude/settings.json", "deny")])
def test_claude_code_files_on_this_host(rel: str, want: str) -> None:
    assert _decide("write_to_file", {"TargetFile": f"{WS}/{rel}", "CodeContent": "x"}).decision == want


@pytest.mark.parametrize("command,decision,rule", [
    (r"Remove-Item -Recurse .agents\skills\x", "force_ask", "ESC-INSTRUCTIONS-DEL"),
    (r"Move-Item .agents\teamwork\s .agents\skills\s", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
    (r"Remove-Item -Recurse -Force .agents", "deny", "DENY-PROTECTED-DEL"),
    (r"Copy-Item .agents\skills\x\SKILL.md .agents\rge.agsl", "deny", "DENY-PROTECTED-WRITE"),
    ("python -c \"open('.agents/hooks.json','w').write('x')\"", "deny", "DENY-PROTECTED-WRITE"),
    ("python -c \"open('.agents/skills/x/SKILL.md','w').write('x')\"", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
    ("python -c \"import os; open(os.path.dirname('.agents/skills/x') + '/../hooks.json','w').write('x')\"", "deny",
     "DENY-PROTECTED-WRITE"),
])
def test_shell_commands_on_agents_folder(command: str, decision: str, rule: str) -> None:
    d = _cmd(command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_old_rule_file_still_asks_for_agents_skills() -> None:
    d = _decide("write_to_file", {"TargetFile": f"{WS}/.agents/skills/x/SKILL.md", "CodeContent": "x"}, OLD_TEMPLATE)
    assert (d.decision, d.rule_id) == ("force_ask", "RGE-BUILTIN-INSTRUCTIONS"), d


def test_agent_instructions_class_from_paths() -> None:
    cfg = PathConfig(workspace_roots=(WS,), ide_user_dir=f"{HOME}/.gemini")
    assert classify_path(f"{WS}/.agents/skills/x/SKILL.md", None, cfg) == ResourceClass.AGENT_INSTRUCTIONS
    assert classify_path(f"{WS}/.agents/hooks.json", None, cfg) == ResourceClass.HOOK_CONFIG
    assert classify_path(f"{WS}/CLAUDE.md", None, cfg) == ResourceClass.WORKSPACE


# ---------------------------------------------------------------------------------------------------------------------
# Review round 1 (dev/B4/items34_review_results.md)
# ---------------------------------------------------------------------------------------------------------------------


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    for d in ("tools", ".agents/skills/x", "src"):
        (root / d).mkdir(parents=True)
    (root / ".agents" / "hooks.json").write_text("{}", encoding="utf-8")
    return root


def _ws_cmd(ws: Path, command: str) -> Any:
    payload = {"workspacePaths": [str(ws)], "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/b4",
               "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(ws)}}}
    return decide(payload, DOCS_RULES, NOW, home=HOME, package_dir=PKG)


@pytest.mark.parametrize("name,code,run,decision,rule", [
    ("fix.py", "open('.agents/hooks.json', 'w').write('x')\n", "python tools/fix.py", "deny", "DENY-PROTECTED-WRITE"),
    ("fix.py", "import helper\nhelper.go('.agents/hooks.json')\n", "python tools/fix.py", "force_ask",
     "ESC-SCRIPT-PROTECTED"),
    ("fix.py", "open('.agents/skills/x/SKILL.md', 'w').write('x')\n", "python tools/fix.py", "force_ask",
     "ESC-SCRIPT-INSTRUCTIONS"),
    ("fix.ps1", "Remove-Item .agents\\rge.agsl\n", r"powershell -File tools\fix.ps1", "deny", "DENY-PROTECTED-DEL"),
    ("fix.ps1", "Remove-Item docs\\a.md\n", r"powershell -File tools\fix.ps1", "force_ask", "ESC-SCRIPT-DOCS"),
])
def test_script_writes_by_class(ws: Path, name: str, code: str, run: str, decision: str, rule: str) -> None:
    (ws / "tools" / name).write_text(code, encoding="utf-8")
    d = _ws_cmd(ws, run)
    assert (d.decision, d.rule_id) == (decision, rule), d
    assert f"tools/{name} line" in (d.reason or ""), d.reason


@pytest.mark.parametrize("command", [
    "'.agents/skills/x/SKILL.md', '.agents/hooks.json' | Remove-Item",
    "('.agents/skills/x/SKILL.md', '.agents/hooks.json') | Remove-Item",
    "'docs/a.md', '.agents/skills/x/SKILL.md' | Remove-Item",
])
def test_piped_literal_list_keeps_the_strictest_target(command: str) -> None:
    d = _cmd(command)
    assert d.decision == "deny" and d.rule_id in ("DENY-PROTECTED-DEL", "DENY-DOCS-DEL"), d


def test_home_rge_folder_is_protected() -> None:
    d = _decide("write_to_file", {"TargetFile": f"{HOME}/.rge/x.txt", "CodeContent": "x"})
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("command", ["rg FromBase64String src", "Select-String -Pattern FromBase64String -Path src\\a.ps1"])
def test_searching_for_frombase64string_is_not_opaque(command: str) -> None:
    assert _cmd(command).decision == "allow"



def test_adapt_keeps_every_path_setting_when_the_artifact_folder_is_given(tmp_path: Path) -> None:
    # review F4: a Windows-form artifactDirectoryPath made adapt() rebuild the path setup without the Claude Code
    # fields (protected names, exempt folders, instruction names, home)
    from rge.agy.adapter import adapt

    root = tmp_path / "p"
    (root / ".claude").mkdir(parents=True)
    art = str(tmp_path / "home" / ".gemini" / "antigravity" / "brain" / "c1").replace("/", "\\")
    cfg = PathConfig(workspace_roots=(str(root),), protected_names=(".claude",), instruction_names=("CLAUDE.md",),
                     home_dir=str(tmp_path / "home"), ide_user_dir=str(tmp_path / "home" / ".gemini"))
    for rel, cls in ((".claude/settings.json", "Protected"), ("CLAUDE.md", "AgentInstructions")):
        payload = {"workspacePaths": [str(root)], "artifactDirectoryPath": art,
                   "toolCall": {"name": "write_to_file", "args": {"TargetFile": str(root / rel), "CodeContent": "x"}}}
        assert adapt(payload, cfg).queries[0].resource == cls, rel



def test_claude_folder_behind_an_unknown_prefix_on_antigravity() -> None:
    cmd = "python -c \"import os; open(os.environ['OUT'] + '/.claude/settings.json', 'w').write('x')\""
    assert _cmd(cmd).decision == "deny"


def test_quoted_robocopy_destination(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    (root / "tools").mkdir(parents=True)
    payload = {"workspacePaths": [str(root)], "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/b4",
               "toolCall": {"name": "run_command", "args": {
                   "CommandLine": 'robocopy tools ".agents/skills/x" settings.json', "Cwd": str(root)}}}
    d = decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home=HOME, package_dir=PKG)  # 4b (Astra A23): the child
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d
