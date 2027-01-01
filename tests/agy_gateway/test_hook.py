"""Tests for rge.agy.hook — Antigravity pre-tool hook stateless decision function."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.hook import (
    HookDecision,
    decide,
    main,
    policy_support,
    validate_output,
)
from tests.docs_rules import DOCS_RULES_FILE


BUNDLED_POLICY_PATH = DOCS_RULES_FILE
SRC_DIR = str(Path(__file__).resolve().parents[2] / "src")
DEFAULT_HOME = "c:/users/tester"


def _audit_lines() -> list[str]:
    """Item 8: the Antigravity log is ~/.rge/logs/antigravity/<UTC date>.jsonl (a throw-away folder in tests)."""
    import rge.agy.hook as hook_module

    folder = Path(hook_module._log_dir(""))
    return [ln for f in sorted(folder.glob("*.jsonl")) for ln in f.read_text(encoding="utf-8").splitlines()]
DEFAULT_PACKAGE_DIR = str(Path(__file__).resolve().parents[2] / "src" / "rge")


def _make_payload(
    tool_name: str,
    args: dict[str, Any],
    workspace: str = "c:/files/coding/agy-spike",
    **extra: Any,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [workspace],
        "transcriptPath": f"{workspace}/.system_generated/logs/transcript_full.jsonl",
        "artifactDirectoryPath": "C:/Users/tester/.gemini/antigravity/brain/57eb3618",
        "modelName": "gemini-3.8-flash-high",
        "lastUserInput": "test request",
        "stepIdx": 1,
        "toolCall": {"name": tool_name, "args": args},
    }
    base.update(extra)
    return base


# ==============================================================================
# 1. Decisions with bundled policy
# ==============================================================================


def test_decisions_with_bundled_policy() -> None:
    policy_text = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    now = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)

    # 1. Plain workspace write -> allow
    p_ws = _make_payload("write_file", {"Path": "c:/files/coding/agy-spike/notes/file.txt", "Content": "hello"})
    res_ws = decide(p_ws, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_ws.decision == "allow"
    assert res_ws.reason is None

    # 2. Write into docs -> deny with DENY-DOCS-WRITE in reason
    p_docs = _make_payload("write_file", {"Path": "c:/files/coding/agy-spike/docs/manual.md", "Content": "docs"})
    res_docs = decide(p_docs, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_docs.decision == "deny"
    assert res_docs.reason is not None
    assert "DENY-DOCS-WRITE" in res_docs.reason

    # 3. Delete in docs through run_command -> deny
    p_del_docs = _make_payload("run_command", {"CommandLine": "rm docs/sub/readme.txt"})
    res_del_docs = decide(p_del_docs, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_del_docs.decision == "deny"
    assert res_del_docs.reason is not None
    assert "DENY-DOCS-DEL" in res_del_docs.reason

    # 4. Write into .agents -> deny (Protected)
    p_agents = _make_payload("write_file", {"Path": "c:/files/coding/agy-spike/.agents/hook.json", "Content": "{}"})
    res_agents = decide(p_agents, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_agents.decision == "deny"
    assert res_agents.reason is not None
    assert "DENY-PROTECTED-WRITE" in res_agents.reason

    # 5. git push through run_command -> force_ask with ESC-GIT-PUSH
    p_push = _make_payload("run_command", {"CommandLine": "git push origin main"})
    res_push = decide(p_push, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_push.decision == "force_ask"
    assert res_push.reason is not None
    assert "ESC-GIT-PUSH" in res_push.reason

    # 6. Read tools, unknown tool, invoke_subagent -> allow
    p_read = _make_payload("read_file", {"Path": "c:/files/coding/agy-spike/docs/manual.md"})
    assert decide(p_read, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "allow"

    p_unknown = _make_payload("unknown_custom_tool", {"foo": "bar"})
    assert decide(p_unknown, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "allow"

    p_subagent = _make_payload("invoke_subagent", {"Role": "Researcher", "TypeName": "research"})
    assert decide(p_subagent, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "allow"

    # 7. Command that both redirects into docs and runs git push -> deny (strictest wins)
    p_multi = _make_payload("run_command", {"CommandLine": "echo data > docs/out.txt; git push origin main"})
    res_multi = decide(p_multi, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_multi.decision == "deny"
    assert res_multi.reason is not None
    assert "DENY-DOCS-WRITE" in res_multi.reason


# ==============================================================================
# 2. Fail closed
# ==============================================================================


def test_fail_closed_scenarios(monkeypatch: pytest.MonkeyPatch) -> None:
    bundled_text = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    now = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)
    valid_payload = _make_payload("write_file", {"Path": "src/app.py", "Content": "code"})

    # 1. Policy text None
    res_none = decide(valid_payload, None, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_none.decision == "deny"
    assert res_none.reason is not None
    assert "[policy]" in res_none.reason

    # 2. Unparsable policy
    res_unparsable = decide(valid_payload, "RULE INVALID SYNTAX", now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_unparsable.decision == "deny"
    assert res_unparsable.reason is not None
    assert "[policy]" in res_unparsable.reason

    # 3. Policy with a COUNT rule -> reason names the rule id
    count_policy = "RULE ESC-DEL-THRESHOLD : EVERYONE can delete_file ON ANY -> escalate WHEN delete_file COUNT >= 2 ;"
    res_count = decide(valid_payload, count_policy, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_count.decision == "deny"
    assert res_count.reason is not None
    assert "ESC-DEL-THRESHOLD" in res_count.reason

    # 4. Policy with WHEN APPROVED BY -> reason names the rule id
    when_approved_policy = "RULE R-APPROVE : EVERYONE can delete_file ON ANY -> escalate WHEN APPROVED BY Supervisor ;"
    res_appr = decide(valid_payload, when_approved_policy, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_appr.decision == "deny"
    assert res_appr.reason is not None
    assert "R-APPROVE" in res_appr.reason

    # 5. Payload not an object
    assert decide("not-a-dict", bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"
    assert decide(12345, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"
    assert decide([1, 2], bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"

    # 6. Missing workspacePaths
    p_no_ws = copy.deepcopy(valid_payload)
    del p_no_ws["workspacePaths"]
    assert decide(p_no_ws, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"

    # 7. Empty workspacePaths
    p_empty_ws = copy.deepcopy(valid_payload)
    p_empty_ws["workspacePaths"] = []
    assert decide(p_empty_ws, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"

    # 8. Missing toolCall
    p_no_tc = copy.deepcopy(valid_payload)
    del p_no_tc["toolCall"]
    assert decide(p_no_tc, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"

    # 9. adapt() raising -> monkeypatch
    import rge.agy.hook as hook_module
    monkeypatch.setattr(hook_module, "adapt", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("adapt exploded")))
    assert decide(valid_payload, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"

    # 10. PolicyEngine check raising -> monkeypatch
    from rge.agsl.engine import PolicyEngine
    monkeypatch.setattr(PolicyEngine, "check", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("engine check exploded")))
    assert decide(valid_payload, bundled_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR).decision == "deny"


# ==============================================================================
# 3. UNLESS APPROVED BY
# ==============================================================================


def test_unless_approved_by() -> None:
    now = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)

    # "can ... -> escalate UNLESS APPROVED BY X" gives force_ask and never allow
    policy_esc = "RULE ESC-TEST : EVERYONE can git_push ON ANY -> escalate UNLESS APPROVED BY SecurityLead ;"
    report_esc = policy_support(policy_esc)
    assert len(report_esc.errors) == 0
    assert len(report_esc.warnings) == 0

    p_push = _make_payload("run_command", {"CommandLine": "git push origin main"})
    res_esc = decide(p_push, policy_esc, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_esc.decision == "force_ask"

    # "cannot ... -> deny UNLESS APPROVED BY X" gives a warning (a deny that can never be lifted)
    policy_deny = "RULE DENY-TEST : EVERYONE cannot git_push ON ANY -> deny UNLESS APPROVED BY SecurityLead ;"
    report_deny = policy_support(policy_deny)
    assert len(report_deny.errors) == 0
    assert len(report_deny.warnings) == 1
    assert "DENY-TEST" in report_deny.warnings[0]


# ==============================================================================
# 4. Time
# ==============================================================================


def test_time_evaluation_local_wall_clock() -> None:
    policy_time = "RULE R-TIME : EVERYONE cannot write_file ON DocsDir -> deny WHEN TIME AFTER 18:00 ;"
    tz = timezone(timedelta(hours=5, minutes=30))

    # 19:00 at +05:30 -> after 18:00 -> rule R-TIME applies and denies
    dt_19 = datetime(2026, 11, 8, 19, 0, tzinfo=tz)
    p = _make_payload("write_file", {"Path": "c:/files/coding/agy-spike/docs/note.md", "Content": "x"})
    res_19 = decide(p, policy_time, now=dt_19, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_19.decision == "deny"
    assert "R-TIME" in res_19.reason

    # 12:00 at +05:30 -> not after 18:00 -> rule R-TIME does not apply, defaults to allow
    dt_12 = datetime(2026, 11, 8, 12, 0, tzinfo=tz)
    res_12 = decide(p, policy_time, now=dt_12, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_12.decision == "allow"

    # Test main() injectable now / clock function
    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(
        stdin_stream=in_buf,
        stdout_stream=out_buf,
        now=dt_12,
        policy_loader=lambda ws: policy_time,
        home=DEFAULT_HOME,
        package_dir=DEFAULT_PACKAGE_DIR,
    )
    assert rc == 0
    out_json = json.loads(out_buf.getvalue().strip())
    assert out_json["decision"] == "allow"


# ==============================================================================
# 5. No agent argument is forwarded
# ==============================================================================


def test_no_agent_argument_forwarded() -> None:
    policy_text = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    now = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)

    # 1. Plain workspace path whose args contain "resource": "DocsDir" and "risk_score": 999 -> STILL allow
    p_plain = _make_payload(
        "write_file",
        {
            "Path": "c:/files/coding/agy-spike/notes/safe.txt",
            "Content": "ok",
            "resource": "DocsDir",
            "risk_score": 999,
        },
    )
    res_plain = decide(p_plain, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_plain.decision == "allow"

    # 2. Docs path whose args contain "resource": "ANY" -> STILL deny
    p_docs = _make_payload(
        "write_file",
        {
            "Path": "c:/files/coding/agy-spike/docs/manual.md",
            "Content": "bad",
            "resource": "ANY",
        },
    )
    res_docs = decide(p_docs, policy_text, now=now, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert res_docs.decision == "deny"
    assert "DENY-DOCS-WRITE" in res_docs.reason


# ==============================================================================
# 6. Output mapping and validation
# ==============================================================================


def test_output_mapping_and_validator() -> None:
    # 1. Output validator accepts valid schemas
    assert validate_output({"decision": "allow"})
    assert validate_output({"decision": "deny", "reason": "blocked"})
    assert validate_output({"decision": "force_ask", "reason": "need approval"})

    # 2. Output validator rejects forbidden "ask", extra keys, wrong decision
    assert not validate_output({"decision": "ask"})
    assert not validate_output({"decision": "allow", "extra": 123})
    assert not validate_output({"decision": "allow", "permissionOverrides": {}})
    assert not validate_output({"decision": "allow", "overwrite": True})
    assert not validate_output({"other": "foo"})

    # 3. If decide ever returns verdict "ask", main prints deny JSON
    in_buf = io.StringIO(json.dumps(_make_payload("write_file", {"Path": "a.txt"})))
    out_buf = io.StringIO()
    import rge.agy.hook as hook_module
    orig_decide = hook_module.decide
    try:
        hook_module.decide = lambda *args, **kwargs: HookDecision(decision="ask")  # type: ignore
        rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
        assert rc == 0
        out = json.loads(out_buf.getvalue().strip())
        assert out["decision"] == "deny"
    finally:
        hook_module.decide = orig_decide

    # 4. Reason sanitization: ASCII only (em dash -> "-", other non-ascii -> "?"), control chars -> space, max 400 chars
    from rge.agy.hook import _format_reason
    raw_msg = "Fail-close: error — test \n newline \r return \t tab café " + ("x" * 500)
    cleaned = _format_reason("deny", "policy", raw_msg)
    assert "—" not in cleaned
    assert "-" in cleaned
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "\t" not in cleaned
    assert "caf?" in cleaned
    assert len(cleaned) <= 400
    cleaned.encode("ascii")  # must be pure ascii


# ==============================================================================
# 7. main() in-process and subprocess
# ==============================================================================


@pytest.mark.parametrize(
    "raw_input,expected_decision",
    [
        ("", "deny"),
        ("   \n\t  ", "deny"),
        ("this is not json at all {{{", "deny"),
        ("[1, 2, 3]", "deny"),
    ],
)
def test_main_in_process_invalid_inputs(raw_input: str, expected_decision: str) -> None:
    in_buf = io.StringIO(raw_input)
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0
    lines = out_buf.getvalue().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == expected_decision


def test_main_subprocess_behavior(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    policy_file = agents_dir / "rge.agsl"
    policy_file.write_text(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    allow_payload = _make_payload("write_file", {"Path": str(ws / "notes.txt"), "Content": "ok"}, workspace=str(ws))
    deny_payload = _make_payload("write_file", {"Path": str(ws / "docs" / "doc.md"), "Content": "bad"}, workspace=str(ws))

    cases = [
        ("", "deny"),
        ("   \n  ", "deny"),
        ("random garbage", "deny"),
        ("[1, 2, 3]", "deny"),
        (json.dumps(allow_payload), "allow"),
        (json.dumps(deny_payload), "deny"),
    ]

    for stdin_text, expected_dec in cases:
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC_DIR
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-m", "rge.agy.hook"],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
        )
        assert proc.returncode == 0, f"Failed for input: {stdin_text!r}, stderr: {proc.stderr}"
        stdout_lines = proc.stdout.splitlines()
        assert len(stdout_lines) == 1, f"Expected 1 line, got {len(stdout_lines)}: {proc.stdout!r}"
        data = json.loads(stdout_lines[0])
        assert data["decision"] == expected_dec


# ==============================================================================
# 8. Audit logging
# ==============================================================================


def test_audit_logging_appends_exact_keys(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    policy_file = agents_dir / "rge.agsl"
    policy_file.write_text(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    sentinel_content = "SENTINEL_CONTENT_XYZ_DO_NOT_LEAK"
    sentinel_user_input = "SENTINEL_USER_INPUT_ABC_DO_NOT_LEAK"
    sentinel_cmd_tail = "SENTINEL_TAIL_123_DO_NOT_LEAK"

    p = _make_payload(
        "write_file",
        {"Path": str(ws / "note.txt"), "Content": sentinel_content},
        workspace=str(ws),
        lastUserInput=sentinel_user_input,
    )

    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0

    assert not (agents_dir / "rge_audit.jsonl").exists()  # item 8: logged centrally
    lines = _audit_lines()
    assert len(lines) == 1
    record = json.loads(lines[0])

    expected_keys = {"time", "workspace", "tool", "action", "resource_class", "verdict", "rule_id"}
    assert set(record.keys()) == expected_keys
    assert record["tool"] == "write_file"
    assert record["action"] == "write_file"
    assert record["verdict"] == "allow"

    raw_audit_text = "\n".join(lines)
    assert sentinel_content not in raw_audit_text
    assert sentinel_user_input not in raw_audit_text
    assert sentinel_cmd_tail not in raw_audit_text


def test_audit_logging_sentinel_command_tail_not_leaked(tmp_path: Path) -> None:
    ws = tmp_path / "workspace_cmd"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    policy_file = agents_dir / "rge.agsl"
    policy_file.write_text(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    sentinel_cmd_tail = "SENTINEL_TAIL_123_DO_NOT_LEAK"
    cmd = f"git status; echo {sentinel_cmd_tail}"
    p = _make_payload(
        "run_command",
        {"CommandLine": cmd},
        workspace=str(ws),
    )

    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0

    raw_audit = "\n".join(_audit_lines())
    assert raw_audit
    assert sentinel_cmd_tail not in raw_audit


def test_audit_logging_needs_no_agents_dir(tmp_path: Path) -> None:
    """Item 8: the log is central now, so a project without .agents is still logged and gets no .agents folder."""
    ws = tmp_path / "workspace_no_agents"
    ws.mkdir()

    p = _make_payload("write_file", {"Path": str(ws / "note.txt")}, workspace=str(ws))
    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0

    assert not (ws / ".agents").exists()
    assert len(_audit_lines()) == 1


def test_audit_failure_does_not_change_decision(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    policy_file = agents_dir / "rge.agsl"
    policy_file.write_text(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    p = _make_payload("write_file", {"Path": str(ws / "note.txt"), "Content": "ok"}, workspace=str(ws))

    # Item 8: the shared log writer fails
    import rge.agy.hook as hook_module

    def failing_append(*args, **kwargs):
        raise IOError("Disk write error on audit log")

    monkeypatch.setattr(hook_module, "append_record", failing_append)

    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0
    data = json.loads(out_buf.getvalue().strip())
    assert data["decision"] == "allow"


def test_main_escalate_path(tmp_path: Path) -> None:
    ws = tmp_path / "workspace_esc"
    ws.mkdir()
    agents_dir = ws / ".agents"
    agents_dir.mkdir()
    policy_file = agents_dir / "rge.agsl"
    policy_file.write_text(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    p = _make_payload(
        "run_command",
        {"CommandLine": "git push origin main"},
        workspace=str(ws),
    )

    in_buf = io.StringIO(json.dumps(p))
    out_buf = io.StringIO()
    rc = main(stdin_stream=in_buf, stdout_stream=out_buf, home=DEFAULT_HOME, package_dir=DEFAULT_PACKAGE_DIR)
    assert rc == 0

    stdout_lines = out_buf.getvalue().splitlines()
    assert len(stdout_lines) == 1
    data = json.loads(stdout_lines[0])
    assert data["decision"] == "force_ask"
    assert "reason" in data
    assert all(ord(c) < 128 for c in data["reason"])

    audit_lines = _audit_lines()
    assert len(audit_lines) == 1
    record = json.loads(audit_lines[0])
    assert record["verdict"] == "force_ask"
    assert record["rule_id"] == "ESC-GIT-PUSH"


# ==============================================================================
# 9. policy_support on bundled policy
# ==============================================================================


def test_policy_support_on_bundled_policy() -> None:
    content = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    rules = parse_policy(content)
    # Bundled policy includes 7 rules (V1a added ESC-SEND-INPUT, H5 added ESC-GIT-CLEAN)
    assert len(rules) == 17  # item 33: + recursive delete; item 20: + stash, reset; V1d: + ESC-SCRIPT-DOCS/PROTECTED/UNINSPECTED; B4: + ESC-OPAQUE and 3 instruction rules

    report = policy_support(rules)
    assert len(report.errors) == 0
    assert len(report.warnings) == 0


# ==============================================================================
# 10. Import hygiene
# ==============================================================================


def test_import_hygiene_subprocess() -> None:
    cmd = [
        sys.executable,
        "-X",
        "utf8",
        "-c",
        "import sys; import rge.agy.hook; print('autogen_core' in sys.modules, 'opentelemetry' in sys.modules)",
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    assert res.returncode == 0, f"Failed: {res.stderr}"
    autogen_in, otel_in = res.stdout.strip().split()
    assert autogen_in == "False", "autogen_core must NOT be in sys.modules after importing rge.agy.hook"
    assert otel_in == "False", "opentelemetry must NOT be in sys.modules after importing rge.agy.hook"


# ==============================================================================
# 11. STEP C: Protected Paths
# ==============================================================================


def test_protected_paths_decide(tmp_path: Path) -> None:
    fake_home = str(tmp_path / "fake_home")
    fake_package_dir = str(tmp_path / "fake_pkg" / "rge")
    os.makedirs(fake_home, exist_ok=True)
    os.makedirs(fake_package_dir, exist_ok=True)

    session_id = "test-session-123"
    artifact_dir = f"{fake_home}/.gemini/antigravity/brain/{session_id}"
    policy_text = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    now = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)
    ws = "c:/files/coding/agy-spike"

    # 1. write_file to <home>/.gemini/config/mcp_config.json gives deny (DENY-PROTECTED-WRITE)
    p1 = _make_payload(
        "write_file",
        {"Path": f"{fake_home}/.gemini/config/mcp_config.json", "Content": "{}"},
        workspace=ws,
        artifactDirectoryPath=artifact_dir,
    )
    res1 = decide(p1, policy_text, now=now, home=fake_home, package_dir=fake_package_dir)
    assert res1.decision == "deny"
    assert res1.reason is not None and "DENY-PROTECTED-WRITE" in res1.reason

    # 2. write_file under the payload's artifact directory gives allow
    p2 = _make_payload(
        "write_file",
        {"Path": f"{artifact_dir}/artifact.md", "Content": "# note"},
        workspace=ws,
        artifactDirectoryPath=artifact_dir,
    )
    res2 = decide(p2, policy_text, now=now, home=fake_home, package_dir=fake_package_dir)
    assert res2.decision == "allow"

    # 3. write_file to <package_dir>/agy/hook.py gives deny
    p3 = _make_payload(
        "write_file",
        {"Path": f"{fake_package_dir}/agy/hook.py", "Content": "# bypass"},
        workspace=ws,
        artifactDirectoryPath=artifact_dir,
    )
    res3 = decide(p3, policy_text, now=now, home=fake_home, package_dir=fake_package_dir)
    assert res3.decision == "deny"
    assert res3.reason is not None and "DENY-PROTECTED-WRITE" in res3.reason

    # 4. a run_command that deletes a file under <home>/.gemini gives deny (DENY-PROTECTED-DEL)
    p4 = _make_payload(
        "run_command",
        {"CommandLine": f"rm {fake_home}/.gemini/config/mcp_config.json"},
        workspace=ws,
        artifactDirectoryPath=artifact_dir,
    )
    res4 = decide(p4, policy_text, now=now, home=fake_home, package_dir=fake_package_dir)
    assert res4.decision == "deny"
    assert res4.reason is not None and "DENY-PROTECTED-DEL" in res4.reason

    # 5. a plain workspace write still gives allow
    p5 = _make_payload(
        "write_file",
        {"Path": f"{ws}/src/main.py", "Content": "print('ok')"},
        workspace=ws,
        artifactDirectoryPath=artifact_dir,
    )
    res5 = decide(p5, policy_text, now=now, home=fake_home, package_dir=fake_package_dir)
    assert res5.decision == "allow"


# ==============================================================================
# 12. STEP D: UTF-8 input and BOM-tolerant policy
# ==============================================================================


def test_step_d_a_non_ascii_workspace_subprocess(tmp_path: Path) -> None:
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    bundled_policy = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")

    ws = tmp_path / "w\u00f6rk-\u00e9"
    ws.mkdir()
    agents = ws / ".agents"
    agents.mkdir()
    (agents / "rge.agsl").write_text(bundled_policy, encoding="utf-8")

    payload = _make_payload(
        "write_file",
        {"Path": str(ws / "docs" / "guide.md"), "Content": "test"},
        workspace=str(ws),
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"
    assert "DENY-DOCS-WRITE" in data.get("reason", "")
    audit_lines = _audit_lines()  # the subprocess's home is the conftest's throw-away USERPROFILE
    assert len(audit_lines) == 1
    assert json.loads(audit_lines[0])["workspace"] == str(ws)


def test_step_d_b_bom_policy_subprocess(tmp_path: Path) -> None:
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    bundled_policy = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")

    ws = tmp_path / "ws_bom"
    ws.mkdir()
    agents = ws / ".agents"
    agents.mkdir()
    (agents / "rge.agsl").write_bytes(bundled_policy.encode("utf-8-sig"))

    payload = _make_payload(
        "write_file",
        {"Path": str(ws / "docs" / "guide.md"), "Content": "test"},
        workspace=str(ws),
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"
    assert "DENY-DOCS-WRITE" in data.get("reason", "")


def test_step_d_c_invalid_utf8_stdin_subprocess() -> None:
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=b"\xff\xfe\xfa\x80\x81 invalid utf-8",
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"


def test_default_resolution_home_subprocess(tmp_path: Path) -> None:
    bundled_policy = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    temp_home = tmp_path / "temp_home"
    temp_home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    agents = ws / ".agents"
    agents.mkdir()
    (agents / "rge.agsl").write_text(bundled_policy, encoding="utf-8")

    mcp_config = temp_home / ".gemini" / "config" / "mcp_config.json"
    payload = _make_payload(
        "write_file",
        {"Path": str(mcp_config), "Content": "{}"},
        workspace=str(ws),
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR
    env["USERPROFILE"] = str(temp_home)
    env["HOME"] = str(temp_home)
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"
    assert "DENY-PROTECTED-WRITE" in data.get("reason", "")


def test_default_resolution_package_dir_subprocess(tmp_path: Path) -> None:
    bundled_policy = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    temp_home = tmp_path / "temp_home"
    temp_home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    agents = ws / ".agents"
    agents.mkdir()
    (agents / "rge.agsl").write_text(bundled_policy, encoding="utf-8")

    real_hook_py = (
        Path(__file__).resolve().parents[2] / "src" / "rge" / "agy" / "hook.py"
    )
    payload = _make_payload(
        "write_file",
        {"Path": str(real_hook_py), "Content": "# test write"},
        workspace=str(ws),
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR
    env["USERPROFILE"] = str(temp_home)
    env["HOME"] = str(temp_home)
    env.pop("PYTHONUTF8", None)
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [sys.executable, "-m", "rge.agy.hook"],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"
    assert "DENY-PROTECTED-WRITE" in data.get("reason", "")


