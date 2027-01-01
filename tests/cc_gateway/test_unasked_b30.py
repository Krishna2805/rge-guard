"""Claude Code 2.1.358 does not show a hook's question for its protected paths (`.claude`, `.git`, ...) in bypassPermissions
mode, it runs the call (issue 103994). RGE blocks there instead. Also: removing RGE's package is not the agent's job."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc, main

PKG = str(Path(__file__).resolve().parents[2] / "src" / "rge")
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def answer(tmp: Path, mode: str | None, tool: str, enforce: bool = True, cwd: str = "", **ti: Any) -> tuple[str, str, dict[str, Any]]:
    root = tmp / "proj"
    root.mkdir(exist_ok=True)
    payload = {"cwd": str(root / cwd), "tool_name": tool, "tool_input": ti, "hook_event_name": "PreToolUse"}
    if mode:
        payload["permission_mode"] = mode
    out, log = io.StringIO(), tmp / "log"
    main(io.StringIO(json.dumps(payload)), out, io.StringIO(), environ={"CLAUDE_PROJECT_DIR": str(root)}, home=str(tmp / "home"), log_dir=str(log),
         now=NOW, mode="enforce" if enforce else "log-only")
    line = json.loads(next(log.glob("*.jsonl")).read_text(encoding="utf-8").splitlines()[-1])
    if not out.getvalue():
        return "none", "", line
    h = json.loads(out.getvalue())["hookSpecificOutput"]
    return h["permissionDecision"], h["permissionDecisionReason"], line


LOST = [("Write", {"file_path": ".husky/CLAUDE.md", "content": "x"}), ("Edit", {"file_path": ".vscode/CLAUDE.md", "old_string": "a", "new_string": "b"}),
        ("Bash", {"command": "echo x > .claude/commands/a.md && git push"}), ("PowerShell", {"command": "Set-Content .claude\\rules\\a.md x; git push"}),
        ("Bash", {"command": "echo x >> .git/info/exclude && git push"}), ("Bash", {"command": "git push; echo x > .vscode/a.json"}),
        ("Bash", {"command": "echo x > .mcp.json && git push"}), ("Bash", {"command": "echo x > .devcontainer.json && git push"}), ("Bash", {"command": "cd .husky; echo x > a; git stash"})]


@pytest.mark.parametrize("mode", ["bypassPermissions", "plan"])
@pytest.mark.parametrize("tool,ti", LOST)
def test_a_question_nobody_would_see_blocks(tmp_path: Path, mode: str, tool: str, ti: dict[str, Any]) -> None:
    got, why, line = answer(tmp_path, mode, tool, **ti)
    assert got == "deny" and "does not show" in why and "own call" in why and "ESC-" in why
    assert line["decision"] == "force_ask" and line["emitted"] == "deny"


@pytest.mark.parametrize("mode", [None, "default", "acceptEdits"])
@pytest.mark.parametrize("tool,ti", LOST)
def test_other_modes_still_ask(tmp_path: Path, mode: str | None, tool: str, ti: dict[str, Any]) -> None:
    assert answer(tmp_path, mode, tool, **ti)[0] == "ask"


@pytest.mark.parametrize("tool,ti,want", [
    ("Bash", {"command": "git push"}, "ask"), ("Bash", {"command": "git push https://github.com/a/b.git main"}, "ask"), ("Write", {"file_path": "CLAUDE.md", "content": "x"}, "ask"),
    ("Bash", {"command": "cat .gitignore; git push"}, "ask"), ("Bash", {"command": "cd .claude/worktrees/w1/ && git push"}, "ask"),
    ("Bash", {"command": "rm -rf build"}, "ask"), ("Bash", {"command": "cat .claude/settings.json"}, "none"), ("Bash", {"command": "echo x > .vscode/a.json"}, "none"),
    ("Write", {"file_path": ".claude/settings.json", "content": "x"}, "deny"), ("Write", {"file_path": ".claude/skills/x/SKILL.md", "content": "x"}, "none"),
    ("Bash", {"command": "echo x > .claude/commands/a.md"}, "none")])
def test_the_rest_is_as_before_in_bypass_mode(tmp_path: Path, tool: str, ti: dict[str, Any], want: str) -> None:
    got, why, _ = answer(tmp_path, "bypassPermissions", tool, **ti)
    assert got == want and "does not show" not in why


def test_the_folder_the_command_runs_in_counts(tmp_path: Path) -> None:
    for d in (".vscode", ".claude/worktrees/w1/src"):
        (tmp_path / "proj" / d).mkdir(parents=True)
    assert answer(tmp_path, "bypassPermissions", "Bash", cwd=".vscode", command="echo x > CLAUDE.md")[0] == "deny"
    assert answer(tmp_path, "bypassPermissions", "Bash", cwd=".claude/worktrees/w1/src", command="git push")[0] == "ask"


def test_log_only_stays_silent(tmp_path: Path) -> None:
    assert answer(tmp_path, "bypassPermissions", "Write", enforce=False, file_path=".claude/settings.json", content="x")[0] == "none"


def test_a_call_that_could_not_be_checked(tmp_path: Path) -> None:
    (tmp_path / "proj" / ".claude").mkdir(parents=True)
    (tmp_path / "proj" / ".claude" / "rge.agsl").write_text("broken", encoding="utf-8")
    assert answer(tmp_path, "bypassPermissions", "Bash", command="echo x > .claude/a")[0] == "deny"
    assert answer(tmp_path, "bypassPermissions", "Bash", command="echo x")[0] == "ask"


# --- the package itself ---------------------------------------------------------------------------------------------------

def both(tmp: Path, command: str) -> set[str]:
    root = tmp / "proj"
    root.mkdir(exist_ok=True)
    a = decide({"workspacePaths": [str(root)], "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(root)}}},
               DEFAULT_POLICY_TEMPLATE, NOW, home=str(tmp / "home"), package_dir=PKG)
    c = [decide_cc({"cwd": str(root), "tool_name": t, "tool_input": {"command": command}}, session_root=str(root), home=str(tmp / "home"),
                   package_dir=PKG, now=NOW) for t in ("Bash", "PowerShell")]
    return {a.decision, *(x.decision for x in c)}


@pytest.mark.parametrize("command", [
    "pip uninstall rge-guard", "pip uninstall -y rge-guard", "pip3 uninstall -y RGE_guard", "python -m pip uninstall -y rge-guard", "py -3.11 -m pip uninstall rge-guard -y",
    "python -m uv pip uninstall rge-guard", "py -m pipx uninstall rge-guard", "python -m pip._internal uninstall -y rge-guard",
    "pip uninstall -y rge-guard==0.1.0", "pip uninstall 'rge-guard>=0.1'", "pip uninstall rge-guard[dev]", "uv pip uninstall rge-guard", "pipx uninstall rge-guard", "uv tool uninstall rge-guard", "uv remove rge-guard", "poetry remove rge-guard",
    "C:/Tools/rge-venv/Scripts/python.exe -m pip uninstall -y lark rge-guard", "C:/Tools/rge-venv/Scripts/pip.exe uninstall -y 'rge-guard'", "echo ok && pip uninstall -y rge-guard"])
def test_the_agent_does_not_remove_the_package(tmp_path: Path, command: str) -> None:
    assert both(tmp_path, command) == {"deny"}


@pytest.mark.parametrize("command", [
    "pip uninstall -y requests", "pip show rge-guard", "pip install rge-guard", "pip download rge-guard", "python -m pip list", "uv pip list", "pip uninstall --help",
    "echo pip uninstall rge-guard", "git commit -m 'pip uninstall rge-guard'", "uv remove requests", "pip uninstall rge-guard-demo"])
def test_other_package_commands_are_free(tmp_path: Path, command: str) -> None:
    assert both(tmp_path, command) == {"allow"}
