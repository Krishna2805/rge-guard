"""Vocabulary, ancestor resource, validation, and coverage tests for V1a."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.adapter import Query, adapt
from rge.agy.hook import decide, policy_support
from rge.agy.install import DEFAULT_POLICY_TEMPLATE, install
from rge.agy.paths import PathConfig
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_POLICY_PATH = REPO_ROOT / "src" / "rge" / "agy" / "policies" / "agy.agsl"
PAYLOAD_FIXTURES_PATH = Path(__file__).resolve().parent / "fixtures" / "agy_payload_fixtures.jsonl"
OBSERVED_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "observed_tools.json"
COVERAGE_DOC_PATH = REPO_ROOT / "docs" / "COVERAGE.md"

WS = "c:/files/coding/rge-agy-demo"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)


def _cfg() -> PathConfig:
    return PathConfig(
        workspace_roots=(WS,),
        docs_dir_names=("docs",),
        hook_dirs=("c:/files/coding/rge-agy-hook",),
        governance_dirs=(PKG_DIR,),
        ide_user_dir=f"{HOME}/.gemini",
    )


def _payload(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [WS],
        "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/57eb3618",
        "toolCall": {"name": tool_name, "args": args},
    }


def _load_payload_fixtures() -> dict[str, dict[str, Any]]:
    fixtures: dict[str, dict[str, Any]] = {}
    for line in PAYLOAD_FIXTURES_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            item = json.loads(line)
            fixtures[item["label"]] = item["payload"]
    return fixtures


# ====================================================================== #
#  1. Ancestor resources                                                 #
# ====================================================================== #


def test_ancestors_inline_policies_and_docs_compat() -> None:
    policy_data = "RULE DENY-DATA : EVERYONE cannot write_file ON data -> deny ;"

    # data/raw/x.csv -> denied
    res_nested = decide(
        _payload("write_file", {"Path": f"{WS}/data/raw/x.csv"}),
        policy_data,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert res_nested.decision == "deny"

    # file named "data" -> denied
    res_file = decide(
        _payload("write_file", {"Path": f"{WS}/data"}),
        policy_data,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert res_file.decision == "deny"

    # database/x.csv and data2/x -> allowed (prefix sharing does not match)
    for safe_rel in ("database/x.csv", "data2/x"):
        res_safe = decide(
            _payload("write_file", {"Path": f"{WS}/{safe_rel}"}),
            policy_data,
            now=NOW,
            home=HOME,
            package_dir=PKG_DIR,
        )
        assert res_safe.decision == "allow", f"Expected allow for {safe_rel}"

    # Different case: DATA/Raw/X.csv -> denied
    res_case = decide(
        _payload("write_file", {"Path": f"{WS}/DATA/Raw/X.csv"}),
        policy_data,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert res_case.decision == "deny"

    # Subdirectory rule: cannot write_file ON data/raw
    policy_raw = "RULE DENY-RAW : EVERYONE cannot write_file ON data/raw -> deny ;"
    assert (
        decide(
            _payload("write_file", {"Path": f"{WS}/data/raw/x.csv"}),
            policy_raw,
            now=NOW,
            home=HOME,
            package_dir=PKG_DIR,
        ).decision
        == "deny"
    )
    assert (
        decide(
            _payload("write_file", {"Path": f"{WS}/data/other/x.csv"}),
            policy_raw,
            now=NOW,
            home=HOME,
            package_dir=PKG_DIR,
        ).decision
        == "allow"
    )

    # Path outside workspace -> only External
    res_ext = adapt(_payload("write_file", {"Path": "d:/outside/a/b/c.txt"}), _cfg())
    assert res_ext.queries == (Query("write_file", "External", "External"),)

    # Path with > 32 segments -> at most 32 ancestor queries and no error
    deep_rel = "/".join(f"d{i}" for i in range(1, 37)) + "/leaf.txt"
    res_deep = adapt(_payload("write_file", {"Path": f"{WS}/{deep_rel}"}), _cfg())
    assert len(res_deep.queries) <= 33  # 1 relative path + at most 32 ancestors
    ancestors = [q.resource for q in res_deep.queries[1:]]
    assert len(ancestors) <= 32
    assert "d1" in ancestors  # top-level segment still covered

    # DENY-DOCS-WRITE counts for docs/a/b.md, and "ON docs" matches too
    bundled = DOCS_RULES
    res_bundled_docs = decide(
        _payload("write_file", {"Path": f"{WS}/docs/a/b.md"}),
        bundled,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert res_bundled_docs.decision == "deny"
    assert res_bundled_docs.reason is not None
    assert "DENY-DOCS-WRITE" in res_bundled_docs.reason

    policy_on_docs = "RULE DENY-DOCS-REL : EVERYONE cannot write_file ON docs -> deny ;"
    assert (
        decide(
            _payload("write_file", {"Path": f"{WS}/docs/a/b.md"}),
            policy_on_docs,
            now=NOW,
            home=HOME,
            package_dir=PKG_DIR,
        ).decision
        == "deny"
    )


# ====================================================================== #
#  2. Aliases (write, read, list_dir, grep_search)                       #
# ====================================================================== #


def test_aliases_write_read_list_search() -> None:
    cfg = _cfg()
    rel = "pkg/sub/file.py"
    expected_resources = ("pkg/sub/file.py", "pkg/sub", "pkg")

    for tool, key in (
        ("write_file", "Path"),
        ("edit_file", "Path"),
        ("write_to_file", "TargetFile"),
        ("replace_file_content", "TargetFile"),
        ("multi_replace_file_content", "TargetFile"),
    ):
        res = adapt(_payload(tool, {key: f"{WS}/{rel}"}), cfg)
        assert res.kind == "governed"
        assert all(q.action == "write_file" for q in res.queries)
        assert tuple(q.resource for q in res.queries) == expected_resources

    for tool, key in (("read_file", "Path"), ("view_file", "AbsolutePath")):
        res = adapt(_payload(tool, {key: f"{WS}/{rel}"}), cfg)
        assert res.kind == "governed"
        assert all(q.action == "read_file" for q in res.queries)
        assert tuple(q.resource for q in res.queries) == expected_resources

    res_ls = adapt(_payload("list_dir", {"DirectoryPath": f"{WS}/pkg/sub"}), cfg)
    assert res_ls.kind == "governed"
    assert tuple((q.action, q.resource) for q in res_ls.queries) == (
        ("list_dir", "pkg/sub"),
        ("list_dir", "pkg"),
    )

    res_grep = adapt(_payload("grep_search", {"SearchPath": f"{WS}/pkg/sub"}), cfg)
    assert res_grep.kind == "governed"
    assert tuple((q.action, q.resource) for q in res_grep.queries) == (
        ("search_files", "pkg/sub"),
        ("search_files", "pkg"),
    )

    # Rule denying read_file ON secrets denies view_file of <workspace>/secrets/key.txt
    policy_secrets = "RULE DENY-SECRETS : EVERYONE cannot read_file ON secrets -> deny ;"
    res_dec = decide(
        _payload("view_file", {"AbsolutePath": f"{WS}/secrets/key.txt"}),
        policy_secrets,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert res_dec.decision == "deny"
    assert res_dec.reason is not None and "DENY-SECRETS" in res_dec.reason


# ====================================================================== #
#  3. Generic tool sanitisation                                          #
# ====================================================================== #


def test_generic_tool_sanitisation_and_enforcement() -> None:
    cfg = _cfg()

    res = adapt(_payload("Frobnicate-It", {"foo": "bar"}), cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("frobnicate_it", "ANY", "ANY"),)

    policy = "RULE DENY-FROB : EVERYONE cannot frobnicate_it ON ANY -> deny ;"
    dec = decide(
        _payload("Frobnicate-It", {"foo": "bar"}),
        policy,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert dec.decision == "deny"

    for bad_name in ("", "123", "9tool"):
        res_bad = adapt(_payload(bad_name, {}), cfg)
        assert res_bad.kind == "governed"
        assert res_bad.queries == (Query("unknown_tool", "ANY", "ANY"),)


# ====================================================================== #
#  4. MCP tools                                                          #
# ====================================================================== #


def test_mcp_call_and_direct_mcp_tools() -> None:
    cfg = _cfg()

    res = adapt(
        _payload(
            "call_mcp_tool",
            {"ServerName": "Google-Developer-Knowledge", "ToolName": "search_documents"},
        ),
        cfg,
    )
    assert res.kind == "governed"
    assert res.queries == (
        Query("mcp_call", "google-developer-knowledge.search_documents", "google-developer-knowledge.search_documents"),
        Query("mcp_call", "google-developer-knowledge", "google-developer-knowledge"),
    )

    res_direct = adapt(_payload("mcp_chrome_devtools_list_pages", {"toolSummary": "List"}), cfg)
    assert res_direct.kind == "governed"
    assert res_direct.queries == (
        Query("mcp_call", "chrome_devtools_list_pages", "chrome_devtools_list_pages"),
    )

    policy_srv = "RULE DENY-GDK : EVERYONE cannot mcp_call ON google-developer-knowledge -> deny ;"
    dec = decide(
        _payload(
            "call_mcp_tool",
            {"ServerName": "Google-Developer-Knowledge", "ToolName": "search_documents"},
        ),
        policy_srv,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert dec.decision == "deny"


# ====================================================================== #
#  5. Web tools                                                          #
# ====================================================================== #


def test_web_and_browser_tools() -> None:
    cfg = _cfg()

    res_sw_dom = adapt(_payload("search_web", {"query": "rge", "domain": "Docs.Python.ORG"}), cfg)
    assert res_sw_dom.queries == (Query("search_web", "docs.python.org", "docs.python.org"),)

    res_sw_any = adapt(_payload("search_web", {"query": "rge"}), cfg)
    assert res_sw_any.queries == (Query("search_web", "ANY", "ANY"),)

    res_url = adapt(
        _payload("read_url_content", {"Url": "https://user:pass@Example.COM:8080/a/b?x=1#top"}),
        cfg,
    )
    assert res_url.queries == (Query("read_url_content", "example.com", "example.com"),)

    for bad_url in ("not a valid url", "://broken", "http://[::1", "", 123):
        res_bad = adapt(_payload("read_url_content", {"Url": bad_url}), cfg)
        assert res_bad.queries == (Query("read_url_content", "ANY", "ANY"),)

    res_open = adapt(_payload("open_browser_url", {"url": "https://Sub.Example.org:443/x"}), cfg)
    assert res_open.queries == (Query("open_browser_url", "sub.example.org", "sub.example.org"),)

    res_click = adapt(_payload("browser_click_element", {"index": 1}), cfg)
    assert res_click.queries == (Query("browser_click_element", "ANY", "ANY"),)

    res_bsub = adapt(_payload("browser_subagent", {"Task": "open page"}), cfg)
    assert res_bsub.queries == (Query("browser_subagent", "ANY", "ANY"),)


# ====================================================================== #
#  6. manage_task & send_input escalation                                #
# ====================================================================== #


def test_manage_task_and_send_input_escalation() -> None:
    cfg = _cfg()

    for val in ("send_input", "Send_Input", "SEND_INPUT"):
        res_si = adapt(_payload("manage_task", {"Action": val, "TaskId": "t1"}), cfg)
        assert res_si.queries == (Query("send_input", "ANY", "send_input"),)

    res_status = adapt(_payload("manage_task", {"Action": "Status", "TaskId": "t1"}), cfg)
    assert res_status.queries == (Query("manage_task", "status", "status"),)

    res_missing = adapt(_payload("manage_task", {"TaskId": "t1"}), cfg)
    assert res_missing.queries == (Query("manage_task", "ANY", "ANY"),)

    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    dec = decide(
        _payload("manage_task", {"Action": "send_input", "TaskId": "t1"}),
        bundled,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert dec.decision == "force_ask"
    assert dec.reason is not None and "ESC-SEND-INPUT" in dec.reason


# ====================================================================== #
#  7. run_command                                                        #
# ====================================================================== #


def test_run_command_adds_any_and_denies_all() -> None:
    cfg = _cfg()

    res_echo = adapt(_payload("run_command", {"CommandLine": "echo hi"}), cfg)
    assert res_echo.kind == "governed"
    assert res_echo.queries == (Query("run_command", "ANY", "ANY"),)

    res_push = adapt(_payload("run_command", {"CommandLine": "git push origin main"}), cfg)
    assert Query("git_push", "ANY", "git push") in res_push.queries
    assert Query("run_command", "ANY", "ANY") in res_push.queries

    policy = "RULE DENY-SHELL : EVERYONE cannot run_command ON ANY -> deny ;"
    for cmd in ("echo hi", "git status", "rm src/a.py"):
        dec = decide(
            _payload("run_command", {"CommandLine": cmd}),
            policy,
            now=NOW,
            home=HOME,
            package_dir=PKG_DIR,
        )
        assert dec.decision == "deny", f"Expected deny for {cmd!r}"


# ====================================================================== #
#  8. Subagent, message, and named generic tools                         #
# ====================================================================== #


def test_subagent_message_and_named_generic_tools() -> None:
    cfg = _cfg()

    res_sub_type = adapt(
        _payload("invoke_subagent", {"TypeName": "Research", "Role": "Codebase Researcher"}),
        cfg,
    )
    assert res_sub_type.queries == (Query("invoke_subagent", "research", "research"),)

    res_sub_role = adapt(_payload("invoke_subagent", {"Role": "Auditor"}), cfg)
    assert res_sub_role.queries == (Query("invoke_subagent", "auditor", "auditor"),)

    res_sub_any = adapt(_payload("invoke_subagent", {}), cfg)
    assert res_sub_any.queries == (Query("invoke_subagent", "ANY", "ANY"),)

    res_msg = adapt(_payload("send_message", {"Recipient": "Agent-1", "Message": "secret"}), cfg)
    assert res_msg.queries == (Query("send_message", "agent-1", "agent-1"),)
    assert "secret" not in res_msg.summary

    res_msg_any = adapt(_payload("send_message", {"Message": "hi"}), cfg)
    assert res_msg_any.queries == (Query("send_message", "ANY", "ANY"),)

    for tool in (
        "schedule",
        "ask_question",
        "define_subagent",
        "generate_image",
        "ask_permission",
        "manage_subagents",
        "list_resources",
        "read_resource",
        "list_permissions",
        "search_marketplace",
        "list_plugin_accounts",
        "finish",
    ):
        res_t = adapt(_payload(tool, {}), cfg)
        assert res_t.kind == "governed"
        assert res_t.queries == (Query(tool, "ANY", "ANY"),)


# ====================================================================== #
#  9. Every emitted (action, resource) of fixture payloads is parsable   #
# ====================================================================== #


def test_every_fixture_emitted_pair_parses_as_agsl_rule() -> None:
    fixtures = _load_payload_fixtures()
    for label, payload in fixtures.items():
        ws_list = payload.get("workspacePaths") or [WS]
        cfg = PathConfig(
            workspace_roots=tuple(ws_list),
            docs_dir_names=("docs",),
            ide_user_dir=f"{HOME}/.gemini",
            artifact_dir=payload.get("artifactDirectoryPath"),
        )
        res = adapt(payload, cfg)
        assert len(res.queries) >= 1, f"{label} yielded no queries"
        for q in res.queries:
            rule_text = f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;"
            rules = parse_policy(rule_text)
            assert len(rules) == 1
            assert rules[0].action == q.action
            assert rules[0].resource == q.resource


# ====================================================================== #
#  10. policy_support validation warnings                                #
# ====================================================================== #


def test_policy_support_warnings_for_actions_and_resources() -> None:
    # Bundled policy: 0 errors, 0 warnings
    bundled_report = policy_support(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"))
    assert bundled_report.ok
    assert bundled_report.errors == ()
    assert bundled_report.warnings == ()

    # Unknown action name warns (including aliased raw names never emitted by adapter)
    rep_unk = policy_support("RULE R_UNK : EVERYONE cannot frobnicate ON ANY -> deny ;")
    assert rep_unk.ok
    assert any("R_UNK" in w and "frobnicate" in w for w in rep_unk.warnings)

    rep_alias = policy_support("RULE R_ALIAS : EVERYONE cannot view_file ON ANY -> deny ;")
    assert rep_alias.ok
    assert any("R_ALIAS" in w and "view_file" in w for w in rep_alias.warnings)

    # Capitals in a file name mean the same file (item 34), so they are no reason to warn
    rep_upper = policy_support("RULE R_UP : EVERYONE cannot write_file ON Data -> deny ;")
    assert rep_upper.ok and rep_upper.warnings == ()

    # Class resources DocsDir, Protected, External, ANY do not warn
    for cls_res in ("DocsDir", "Protected", "External", "ANY"):
        rep_cls = policy_support(f"RULE R_CLS : EVERYONE cannot write_file ON {cls_res} -> deny ;")
        assert rep_cls.ok
        assert rep_cls.warnings == (), f"Unexpected warning for {cls_res}: {rep_cls.warnings}"

    # git_* reserved for V1b does not warn
    rep_git = policy_support("RULE R_GIT : EVERYONE can git_whatever ON ANY -> escalate ;")
    assert rep_git.ok
    assert rep_git.warnings == ()


# ====================================================================== #
#  11. rge init template header, 6 rules, pinned-Python note, warnings   #
# ====================================================================== #


def test_rge_init_template_notes_and_kept_policy_warnings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proj = tmp_path / "fresh"
    proj.mkdir()
    rc = install(project_dir=proj)
    assert rc == 0
    cap = capsys.readouterr()

    # Template has 6 rules and no "Gateway" in header
    assert "Gateway" not in DEFAULT_POLICY_TEMPLATE.splitlines()[0]
    assert "RGE policy for Antigravity" in DEFAULT_POLICY_TEMPLATE.splitlines()[0]
    template_rules = parse_policy(DEFAULT_POLICY_TEMPLATE)
    assert len(template_rules) == 17  # item 33: + recursive delete; item 20: + stash, reset; V1d: + 3 script rules; B4: + ESC-OPAQUE and 3 instruction rules
    assert any(r.id == "ESC-SEND-INPUT" and r.action == "send_input" for r in template_rules)

    # Pinned-Python note printed
    assert "Python path" in cap.out
    assert "deny" in cap.out.lower()

    # Kept policy with unknown action prints WARNING with rge validate wording
    proj2 = tmp_path / "kept"
    proj2.mkdir()
    assert install(project_dir=proj2) == 0
    capsys.readouterr()

    (proj2 / ".agents" / "rge.agsl").write_text(
        "RULE R_BAD_ACT : EVERYONE cannot imaginary_action ON ANY -> deny ;\n",
        encoding="utf-8",
    )
    rc2 = install(project_dir=proj2, force=True)
    assert rc2 == 0
    cap2 = capsys.readouterr()
    combined = cap2.out + cap2.err
    assert "WARNING:" in combined
    assert "R_BAD_ACT" in combined
    assert "imaginary_action" in combined


# ====================================================================== #
#  STEP D.2: Table-driven synthetic payload test over observed_tools.json #
# ====================================================================== #


def _synthetic_value(key: str) -> Any:
    if key in ("AbsolutePath", "DirectoryPath", "Path", "SearchPath", "TargetFile", "Cwd"):
        return "src/x.py"
    if key == "Url":
        return "https://Example.com:8080/a"
    if key == "CommandLine":
        return "echo hi"
    if key == "Action":
        return "status"
    if key == "ServerName":
        return "srv"
    if key == "ToolName":
        return "tl"
    if key == "Recipient":
        return "agent"
    if key == "TypeName":
        return "t"
    if key == "domain":
        return "example.com"
    if key in ("Includes", "MediaPaths", "ReplacementChunks", "questions"):
        return []
    if key in ("Arguments", "ArtifactMetadata"):
        return {}
    return "x"


def test_observed_tools_synthetic_and_empty_args() -> None:
    entries = json.loads(OBSERVED_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert len(entries) >= 84
    cfg = _cfg()
    seen_tools: set[str] = set()

    for entry in entries:
        tool = entry["tool"]
        keys = entry["keys"]
        args = {k: _synthetic_value(k) for k in keys}
        res = adapt(_payload(tool, args), cfg)
        assert res.kind == "governed", f"Expected governed for {tool} with keys {keys}"
        assert len(res.queries) >= 1, f"Expected >=1 query for {tool} with keys {keys}"
        for q in res.queries:
            rules = parse_policy(f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;")
            assert len(rules) == 1

        if tool not in seen_tools:
            seen_tools.add(tool)
            res_empty = adapt(_payload(tool, {}), cfg)
            assert res_empty.kind == "governed", f"Expected governed for {tool} with empty args"
            assert len(res_empty.queries) >= 1, f"Expected >=1 query for {tool} with empty args"
            for q in res_empty.queries:
                rules = parse_policy(f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;")
                assert len(rules) == 1


# ====================================================================== #
#  STEP D.3: Coverage doc stays in sync with generator                   #
# ====================================================================== #


def test_coverage_markdown_matches_generated() -> None:
    from tests.agy_gateway.coverage_helper import generate_coverage_markdown

    assert COVERAGE_DOC_PATH.is_file(), f"Missing {COVERAGE_DOC_PATH}; run scripts/make_coverage.py"
    expected = generate_coverage_markdown(OBSERVED_FIXTURE_PATH)
    actual = COVERAGE_DOC_PATH.read_text(encoding="utf-8")
    assert actual == expected
    assert "Resource naming" in actual
    for required in (
        "lower-case",
        "/",
        "ancestors",
        "DocsDir",
        "Protected",
        "External",
        "ANY",
        "AgentInstructions",
        "paths outside every workspace root are External, except protected places",
        "Flag actions (`git_push_force`, `git_reset_hard`, `git_clean_force`, `git_stash_push`, `run_command_opaque`)",
    ):
        assert required in actual, f"Missing {required!r} in COVERAGE.md header"
    class_lines = [line for line in actual.splitlines() if line.startswith("- Class names:")]
    assert len(class_lines) == 1
    assert "Opaque" not in class_lines[0]
    run_cmd_rows = [line for line in actual.splitlines() if line.startswith("| `run_command` |")]
    assert len(run_cmd_rows) == 1
    assert "git_<sub>" in run_cmd_rows[0]
    assert "run_command_opaque" in run_cmd_rows[0]
    assert "Opaque" not in run_cmd_rows[0]
