"""Lead 12: Antigravity's `send_command_input` types into a running terminal, like `manage_task` with Action
`send_input`, so it is governed by the same action (ESC-SEND-INPUT asks).

Evidence (RGE_Notes keep-for-now/RGE_AGY_TRUTH.md, section 3.1c): SEND_COMMAND_INPUT is a step type in Antigravity's
binaries (I1 inventory) and a tool name in a prompt extraction of Antigravity 1.104.0; it was never called in the
31,810 recorded tool calls, where typing into a terminal went through manage_task. Before this change a call named
send_command_input became an action of its own name, which no default rule matched (allowed).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from rge.agy.adapter import adapt
from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.agy.paths import PathConfig

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
WS = "c:/files/coding/agy-b12"


def _decide(tool: str, args: dict[str, Any]) -> Any:
    return decide({"workspacePaths": [WS], "toolCall": {"name": tool, "args": args}}, DEFAULT_POLICY_TEMPLATE, NOW,
                  home="c:/users/tester", package_dir=r"C:\pkg\rge")


@pytest.mark.parametrize("args", [
    {"CommandId": "abc", "Input": "git push\n"},
    {"CommandId": "abc", "Input": "y\n"},
    {},
])
def test_send_command_input_asks_like_manage_task_send_input(args: dict[str, Any]) -> None:
    d = _decide("send_command_input", args)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SEND-INPUT"), d
    m = _decide("manage_task", {"Action": "send_input", "Input": "y\n"})
    assert (m.decision, m.rule_id) == ("force_ask", "ESC-SEND-INPUT"), m


def test_send_command_input_is_the_send_input_action() -> None:
    cfg = PathConfig(workspace_roots=(WS,), home_dir="c:/users/tester", governance_dirs=(r"C:\pkg\rge",))
    res = adapt({"workspacePaths": [WS], "toolCall": {"name": "send_command_input", "args": {"Input": "x"}}}, cfg)
    assert [(q.action, q.resource) for q in res.queries] == [("send_input", "ANY"), ("send_command_input", "ANY")]


@pytest.mark.parametrize("extra,expected", [
    ("RULE MINE : EVERYONE cannot send_command_input ON ANY -> deny ;", ("deny", "MINE")),  # an older custom rule
    ("RULE MINE : EVERYONE cannot send_input ON ANY -> deny ;", ("deny", "MINE")),
    ("RULE MINE : EVERYONE can send_command_input ON ANY -> allow ;", ("force_ask", "ESC-SEND-INPUT")),
])
def test_rules_for_either_action_apply(extra: str, expected: tuple[str, str]) -> None:
    d = decide({"workspacePaths": [WS], "toolCall": {"name": "send_command_input", "args": {"Input": "x"}}},
               DEFAULT_POLICY_TEMPLATE + extra + "\n", NOW, home="c:/users/tester", package_dir=r"C:\pkg\rge")
    assert (d.decision, d.rule_id) == expected, d
    alone = decide({"workspacePaths": [WS], "toolCall": {"name": "send_command_input", "args": {"Input": "x"}}},
                   extra + "\n", NOW, home="c:/users/tester", package_dir=r"C:\pkg\rge")
    if expected[0] == "deny":
        assert (alone.decision, alone.rule_id) == expected, alone


@pytest.mark.parametrize("tool,args", [
    ("command_status", {"CommandId": "abc"}),
    ("read_terminal", {"Name": "t1"}),
    ("manage_task", {"Action": "list"}),
])
def test_neighbouring_terminal_tools_are_unchanged(tool: str, args: dict[str, Any]) -> None:
    assert _decide(tool, args).decision == "allow"


# --- round 2 (Hydrogen r1, pre-existing): other unverified step types ---------------------------------------------

R = "r" + "m"


@pytest.mark.parametrize("tool,args,expected", [
    ("shell_exec", {"CommandLine": f"{R} -rf docs"}, ("deny", "DENY-DOCS-DEL")),
    ("shell_exec", {"Command": "git push"}, ("force_ask", "ESC-GIT-PUSH")),
    ("shell_exec", {"CommandLine": "echo hi"}, ("allow", None)),
    ("shell_exec", {}, ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
    ("delete_directory", {"DirectoryPath": "docs"}, ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
    ("move", {"Source": "a", "Destination": "b"}, ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
])
def test_unverified_step_types(tool: str, args: dict[str, Any], expected: tuple[str, Any]) -> None:
    d = _decide(tool, args)
    assert (d.decision, d.rule_id) == expected, d


@pytest.mark.parametrize("tool,args", [
    ("shell_exec", {"CommandLine": "echo hi"}),
    ("delete_directory", {"DirectoryPath": "x"}),
    ("move", {}),
    ("send_command_input", {"Input": "x"}),
])
def test_a_custom_rule_on_the_tool_name_still_applies(tool: str, args: dict[str, Any]) -> None:
    policy = DEFAULT_POLICY_TEMPLATE + f"RULE MINE : EVERYONE cannot {tool} ON ANY -> deny ;\n"
    d = decide({"workspacePaths": [WS], "toolCall": {"name": tool, "args": args}}, policy, NOW,
               home="c:/users/tester", package_dir=r"C:\pkg\rge")
    assert (d.decision, d.rule_id) == ("deny", "MINE"), d


def test_typed_text_is_not_shown_in_the_reason() -> None:
    d = _decide("send_command_input", {"Input": "hunter2-secret\n"})
    assert "hunter2" not in (d.reason or "") and "hunter2" not in (d.detail or "")

# --- round 3 (Astra r2 and Hydrogen r2): shell_exec field spellings, blanks, conflicts and the folder -------------

@pytest.mark.parametrize("args,expected", [
    ({"command": "git push"}, ("force_ask", "ESC-GIT-PUSH")),  # lowercase spelling
    ({"CommandLine": "  ", "Command": "echo hi > docs/a.md"}, ("deny", "DENY-DOCS-WRITE")),  # a blank field is skipped
    ({"CommandLine": "", "command": "   "}, ("force_ask", "ESC-SCRIPT-UNINSPECTED")),  # only blanks
    ({"CommandLine": "echo hi", "Command": f"{R} -rf docs"}, ("deny", "DENY-DOCS-DEL")),  # the second command counts
    ({"command": "echo hi > a.md", "cwd": f"{WS}/docs"}, ("deny", "DENY-DOCS-WRITE")),  # lowercase folder
    ({"CommandLine": "echo hi > a.md", "Cwd": WS, "cwd": f"{WS}/docs"}, ("deny", "DENY-DOCS-WRITE")),  # both folders
])
def test_shell_exec_reads_every_field(args: dict[str, Any], expected: tuple[str, Any]) -> None:
    d = _decide("shell_exec", args)
    assert (d.decision, d.rule_id) == expected, d


@pytest.mark.parametrize("args", [
    {"CommandLine": "echo hi", "command": "echo bye"},
    {"CommandLine": 123, "Command": "echo hi"},
    {"CommandLine": "echo hi", "Cwd": WS, "cwd": f"{WS}/src"},
])
def test_shell_exec_asks_when_fields_disagree(args: dict[str, Any]) -> None:
    cfg = PathConfig(workspace_roots=(WS,), home_dir="c:/users/tester", governance_dirs=(r"C:\pkg\rge",))
    res = adapt({"workspacePaths": [WS], "toolCall": {"name": "shell_exec", "args": args}}, cfg)
    assert ("script_uninspected", "ANY") in [(q.action, q.resource) for q in res.queries]
    assert _decide("shell_exec", args).decision == "force_ask"


def test_shell_exec_with_one_command_does_not_add_an_ask() -> None:
    cfg = PathConfig(workspace_roots=(WS,), home_dir="c:/users/tester", governance_dirs=(r"C:\pkg\rge",))
    res = adapt({"workspacePaths": [WS], "toolCall": {"name": "shell_exec",
                                                      "args": {"CommandLine": "echo hi", "Command": "echo hi"}}}, cfg)
    assert "script_uninspected" not in [q.action for q in res.queries]

# --- round 4 (Astra r3, pre-existing): a blank Cwd does not hide the payload's working directory ------------------

@pytest.mark.parametrize("tool,args", [
    ("run_command", {"CommandLine": "echo hi > a.md", "Cwd": "   "}),
    ("run_command", {"CommandLine": "echo hi > a.md", "Cwd": ""}),
    ("shell_exec", {"CommandLine": "echo hi > a.md", "Cwd": "  "}),
])
def test_a_blank_cwd_falls_back_to_the_payload_cwd(tool: str, args: dict[str, Any]) -> None:
    d = decide({"workspacePaths": [WS], "cwd": f"{WS}/docs", "toolCall": {"name": tool, "args": args}},
               DEFAULT_POLICY_TEMPLATE, NOW, home="c:/users/tester", package_dir=r"C:\pkg\rge")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d
