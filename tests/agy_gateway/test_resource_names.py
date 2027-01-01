"""Tests for V1b Part 1: resource sanitisation, real-hook mixed-case ancestors, and policy_support actions."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.adapter import Query, adapt
from rge.agy.hook import decide, policy_support
from rge.agy.paths import PathConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = str(REPO_ROOT / "src")
WS = "c:/files/coding/rge-agy-demo"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 11, 6, 0, tzinfo=timezone.utc)


def _cfg(ws: str = WS) -> PathConfig:
    return PathConfig(
        workspace_roots=(ws,),
        docs_dir_names=("docs",),
        hook_dirs=("c:/files/coding/rge-agy-hook",),
        governance_dirs=(PKG_DIR,),
        ide_user_dir=f"{HOME}/.gemini",
    )


def _payload(tool_name: str, args: dict[str, Any], ws: str = WS) -> dict[str, Any]:
    return {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [ws],
        "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/57eb3618",
        "toolCall": {"name": tool_name, "args": args},
    }


def test_resource_sanitiser_specific_cases_and_ordinary_paths() -> None:
    cfg = _cfg()

    # Ordinary paths remain unchanged
    for rel, expected in (
        ("src/main.py", ("src/main.py", "src")),
        ("docs/a.md", ("DocsDir", "docs/a.md", "docs")),
        ("data/raw-x.v1", ("data/raw-x.v1", "data")),
    ):
        res = adapt(_payload("write_file", {"Path": f"{WS}/{rel}"}), cfg)
        assert tuple(q.resource for q in res.queries) == expected

    # Space + leading digit segments
    res_spaces = adapt(_payload("write_file", {"Path": f"{WS}/My Docs/2024 data/x.csv"}), cfg)
    assert res_spaces.queries == (
        Query("write_file", "my_docs/_2024_data/x.csv", "my_docs/_2024_data/x.csv"),
        Query("write_file", "my_docs/_2024_data", "my_docs/_2024_data"),
        Query("write_file", "my_docs", "my_docs"),
    )
    dec_spaces = decide(
        _payload("write_file", {"Path": f"{WS}/My Docs/2024 data/x.csv"}),
        "RULE T : EVERYONE cannot write_file ON my_docs -> deny ;",
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert dec_spaces.decision == "deny"

    # IPv4 / IPv6 hosts
    res_ipv4 = adapt(_payload("read_url_content", {"Url": "http://127.0.0.1:8080/a"}), cfg)
    assert res_ipv4.queries == (Query("read_url_content", "_127.0.0.1", "_127.0.0.1"),)

    res_ipv6 = adapt(_payload("read_url_content", {"Url": "http://[::1]/"}), cfg)
    assert len(res_ipv6.queries) == 1
    rules_v6 = parse_policy(
        f"RULE T : EVERYONE can {res_ipv6.queries[0].action} ON {res_ipv6.queries[0].resource} -> allow ;"
    )
    assert len(rules_v6) == 1

    res_browser_v4 = adapt(_payload("browser_click_element", {"Url": "http://127.0.0.1:8080/a"}), cfg)
    assert res_browser_v4.queries == (Query("browser_click_element", "_127.0.0.1", "_127.0.0.1"),)

    # search_web domain
    res_dom = adapt(_payload("search_web", {"query": "x", "domain": "2024 Example.com"}), cfg)
    assert res_dom.queries == (Query("search_web", "_2024_example.com", "_2024_example.com"),)

    # Recipient starting with digit
    res_rec = adapt(_payload("send_message", {"Recipient": "3f2a-uuid", "Message": "hi"}), cfg)
    assert res_rec.queries == (Query("send_message", "_3f2a-uuid", "_3f2a-uuid"),)

    # MCP ServerName with spaces / punctuation and direct mcp_<x>
    res_mcp = adapt(
        _payload("call_mcp_tool", {"ServerName": "My Server!", "ToolName": "1tool"}),
        cfg,
    )
    assert res_mcp.queries == (
        Query("mcp_call", "my_server_._1tool", "my_server_._1tool"),
        Query("mcp_call", "my_server_", "my_server_"),
    )
    res_mcp_srv = adapt(_payload("call_mcp_tool", {"ServerName": "My Server!"}), cfg)
    assert res_mcp_srv.queries == (Query("mcp_call", "my_server_", "my_server_"),)

    res_mcp_direct = adapt(_payload("mcp_My Server! (1)", {}), cfg)
    assert len(res_mcp_direct.queries) == 1
    assert res_mcp_direct.queries[0].action == "mcp_call"
    parse_policy(
        f"RULE T : EVERYONE can mcp_call ON {res_mcp_direct.queries[0].resource} -> allow ;"
    )

    # Subagent TypeName and task Action
    res_sub = adapt(_payload("invoke_subagent", {"TypeName": "9-dev team@x"}), cfg)
    assert res_sub.queries == (Query("invoke_subagent", "_9-dev_team_x", "_9-dev_team_x"),)

    res_task = adapt(_payload("manage_task", {"Action": "1-check:status"}), cfg)
    assert res_task.queries == (Query("manage_task", "_1-check_status", "_1-check_status"),)

    # 200-char cap including leading-digit prefix
    long_rec = "9" + ("a" * 250)
    res_long = adapt(_payload("send_message", {"Recipient": long_rec, "Message": "hi"}), cfg)
    assert len(res_long.queries[0].resource) == 200
    assert res_long.queries[0].resource.startswith("_9")

    # Tool name with unicode gives valid action (unknown_tool or underscores)
    for uni_tool in ("tëst_🔥", "9🔥tool", "🔥"):
        res_uni = adapt(_payload(uni_tool, {}), cfg)
        assert len(res_uni.queries) == 1
        q = res_uni.queries[0]
        assert q.action == "unknown_tool" or all(c == "_" or c.isalnum() for c in q.action)
        rules = parse_policy(f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;")
        assert len(rules) == 1


HOSTILE_STRINGS: tuple[str, ...] = (
    "space here",
    "col:on:test",
    "[brackets]",
    "{braces}",
    "(parens)",
    "a@b+c",
    "quote'single",
    'quote"double',
    "back\\slash",
    "café-naïve",
    "日本語テスト",
    "🔥emoji🚀",
    "123leading",
    "0",
    "-leading-dash",
    "-",
    "",
    "   ",
    "x" * 300,
    "9" + "z" * 300,
    "ctrl\x00null",
    "ctrl\nnewline",
    "ctrl\rreturn",
    "ctrl\ttab",
    "ctrl\x07bell\x7fdel",
    "semi;colon|pipe&amp",
    "hash#comment",
    "//double-slash",
    "...",
    "~tilde/sub",
    "a!b?c*d",
    "a=b,c<d>e",
    "ANY",
    "DocsDir",
    "user:pass@[::1]:8080",
)


def test_hostile_strings_property_all_emit_parsable_agsl() -> None:
    assert len(HOSTILE_STRINGS) >= 30
    cfg = _cfg()

    for s in HOSTILE_STRINGS:
        cases = [
            ("write_file", {"Path": f"{WS}/{s}/leaf.txt"}),
            ("write_file", {"Path": f"{WS}/{s}"}),
            ("read_url_content", {"Url": s}),
            ("read_url_content", {"Url": f"http://{s}/path"}),
            ("browser_click_element", {"Url": f"https://{s}/x"}),
            ("call_mcp_tool", {"ServerName": s, "ToolName": s}),
            (f"mcp_{s}", {}),
            ("send_message", {"Recipient": s, "Message": "m"}),
            ("invoke_subagent", {"TypeName": s}),
            ("search_web", {"query": "q", "domain": s}),
            ("manage_task", {"Action": s}),
        ]
        for tool_name, args in cases:
            res = adapt(_payload(tool_name, args), cfg)
            assert len(res.queries) >= 1, f"No queries for {tool_name} with {s!r}"
            for q in res.queries:
                assert len(q.resource) <= 200
                rule_text = f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;"
                rules = parse_policy(rule_text)
                assert len(rules) == 1
                assert rules[0].action == q.action
                assert rules[0].resource == q.resource


def _run_real_hook_subprocess(payload: dict[str, Any], home_dir: Path) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0, f"Hook exited {proc.returncode}, stderr={proc.stderr!r}"
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1, f"Expected 1 JSON line, got {lines!r}"
    return json.loads(lines[0])


def test_real_hook_mixed_case_backslash_ancestors(tmp_path: Path) -> None:
    ws = tmp_path / "Project One"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    (agents_dir / "rge.agsl").write_text(
        "RULE T : EVERYONE cannot write_file ON data -> deny ;\n",
        encoding="utf-8",
    )
    temp_home = tmp_path / "TempHome"
    temp_home.mkdir()

    ws_backslash = str(ws)
    assert "\\" in ws_backslash and "Project One" in ws_backslash

    def make_write_payload(path_val: str, ws_val: str, cwd: str | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {"Path": path_val, "Content": "x"}
        if cwd is not None:
            args["Cwd"] = cwd
        return {
            "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
            "workspacePaths": [ws_val],
            "artifactDirectoryPath": str(temp_home / ".gemini" / "antigravity" / "brain" / "s1"),
            "toolCall": {"name": "write_file", "args": args},
        }

    # 1. <ws>\Data\Raw\X.csv -> deny with rule id T
    out1 = _run_real_hook_subprocess(
        make_write_payload(str(ws / "Data" / "Raw" / "X.csv"), ws_backslash),
        temp_home,
    )
    assert out1["decision"] == "deny"
    assert "T" in out1.get("reason", "")

    # 2. <ws>\Database\x.csv -> allow
    out2 = _run_real_hook_subprocess(
        make_write_payload(str(ws / "Database" / "x.csv"), ws_backslash),
        temp_home,
    )
    assert out2["decision"] == "allow"

    # 3. Relative Data\Raw\X.csv with Cwd = <ws> -> deny
    out3 = _run_real_hook_subprocess(
        make_write_payload(r"Data\Raw\X.csv", ws_backslash, cwd=ws_backslash),
        temp_home,
    )
    assert out3["decision"] == "deny"
    assert "T" in out3.get("reason", "")

    # 4. Workspace given with forward slashes and trailing slash -> deny
    ws_forward_trailing = ws.as_posix() + "/"
    out4 = _run_real_hook_subprocess(
        make_write_payload(str(ws / "Data" / "Raw" / "X.csv"), ws_forward_trailing),
        temp_home,
    )
    assert out4["decision"] == "deny"
    assert "T" in out4.get("reason", "")


@pytest.mark.parametrize(
    "action_name",
    [
        "browser_click_element",
        "browser_navigate",
        "command_status",
        "send_command_input",
        "read_terminal",
        "view_file_outline",
        "view_code_item",
        "find_by_name",
        "codebase_search",
        "search_in_file",
        "delete_directory",
        "move",
        "shell_exec",
        "notify_user",
        "tool_search",
        "edit_notebook",
        "execute_notebook",
        "read_notebook",
        "run_extension_code",
        "restart_dev_server",
    ],
)
def test_policy_support_known_actions_and_browser_pattern_no_warning(action_name: str) -> None:
    report = policy_support(f"RULE R_OK : EVERYONE cannot {action_name} ON ANY -> deny ;")
    assert report.ok
    assert report.warnings == (), f"Unexpected warning for {action_name}: {report.warnings}"


def test_policy_support_made_up_action_still_warns() -> None:
    report = policy_support("RULE R_BAD : EVERYONE cannot made_up_action_xyz ON ANY -> deny ;")
    assert report.ok
    assert any("R_BAD" in w and "made_up_action_xyz" in w for w in report.warnings)
