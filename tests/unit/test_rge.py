"""Unit tests for top-level rge package exports, docstring, and CLI entry point."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import rge
from rge import PolicyDecision, PolicyEngine, PolicyQuery, make_default_context, parse_policy
from rge.cli import main


def test_import_rge_does_not_import_autogen_core() -> None:
    """Ensure that importing rge does not import autogen_core."""
    code = "import sys; sys.path.insert(0, 'src'); import rge; sys.exit(0 if 'autogen_core' not in sys.modules else 1)"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"import rge failed or imported autogen_core: {proc.stderr}"


def test_rge_reexports() -> None:
    """Ensure all required symbols and __version__ are re-exported."""
    assert callable(rge.parse_policy)
    assert rge.PolicyEngine is PolicyEngine
    assert rge.PolicyQuery is PolicyQuery
    assert rge.PolicyDecision is PolicyDecision
    assert callable(rge.make_default_context)
    assert rge.__version__ == "0.1.0"
    assert set(rge.__all__) == {
        "parse_policy",
        "PolicyEngine",
        "PolicyQuery",
        "PolicyDecision",
        "make_default_context",
        "__version__",
    }


def test_rge_quickstart_execution() -> None:
    """Verify that the quickstart example from rge.__doc__ executes and behaves correctly."""
    policy = "RULE R1 : DevOpsAgent cannot deploy ON ProductionSystem -> deny ;"
    engine = PolicyEngine(rules=parse_policy(policy))
    query = PolicyQuery(
        agent_id="DevOpsAgent",
        action="deploy",
        resource="ProductionSystem",
        context=make_default_context(),
    )
    decision = engine.check(query)
    assert decision.decision == "deny"
    assert decision.policy_ids == ["R1"]


def test_cli_main_validate_success(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Test rge.cli:main validate subcommand on a valid policy file."""
    policy_file = tmp_path / "valid.agsl"
    policy_file.write_text(
        "RULE R1 : DevOpsAgent cannot deploy ON ProductionSystem -> deny ;\n",
        encoding="utf-8",
    )
    rc = main(["validate", "--policy", str(policy_file)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "OK - 1 rule(s) parsed successfully." in captured.out


def test_cli_main_validate_broken_returns_nonzero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test rge.cli:main validate subcommand on a broken policy file returns non-zero."""
    policy_file = tmp_path / "broken.agsl"
    policy_file.write_text("INVALID AGSL CONTENT ;;;", encoding="utf-8")
    rc = main(["validate", "--policy", str(policy_file)])
    assert rc != 0
    captured = capsys.readouterr()
    assert "INVALID" in captured.err


def test_cli_main_check_returns_expected_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test rge.cli:main check subcommand returns expected decision."""
    policy_file = tmp_path / "test.agsl"
    policy_file.write_text(
        "RULE R1 : DevOpsAgent cannot deploy ON ProductionSystem -> deny ;\n",
        encoding="utf-8",
    )
    rc = main([
        "check",
        "--policy",
        str(policy_file),
        "--agent",
        "DevOpsAgent",
        "--action",
        "deploy",
        "--resource",
        "ProductionSystem",
    ])
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["decision"] == "deny"
    assert data["policy_ids"] == ["R1"]
