"""Bundled Antigravity policy and the recorded payload fixtures (batch 4).

Replaces coverage removed with the AutoGen monitor in 233e859:
- tests/agy_gateway/test_policy.py::test_policy_file_parses_and_validates (exact ordered rules)
- tests/agy_gateway/test_policy.py::test_adapter_integration_with_fixtures (now every fixture
  payload goes end to end through the real hook decision, decide(), with agy.agsl).

The rule table is pinned on purpose: any change to the default policy is security-critical
and must change this test in the same commit.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.hook import decide
from rge.cli import main as cli_main

REPO = Path(__file__).resolve().parents[2]
POLICY_PATH = REPO / "src" / "rge" / "agy" / "policies" / "agy.agsl"
FIXTURES_PATH = Path(__file__).resolve().parent / "fixtures" / "agy_payload_fixtures.jsonl"
HOME = "c:/users/tester"
PACKAGE_DIR = str(REPO / "src" / "rge")
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)

# (id, principal, verb, action, resource, effect, has UNLESS APPROVED BY)
EXPECTED_RULES = [
    ("ESC-README-WRITE", "EVERYONE", "can", "write_file", "README.md", "escalate", False),  # item 34: docs/ free, an example instead
    ("ESC-README-DEL", "EVERYONE", "can", "delete_file", "README.md", "escalate", False),
    ("DENY-PROTECTED-WRITE", "EVERYONE", "cannot", "write_file", "Protected", "deny", False),
    ("DENY-PROTECTED-DEL", "EVERYONE", "cannot", "delete_file", "Protected", "deny", False),
    ("ESC-INSTRUCTIONS-WRITE", "EVERYONE", "can", "write_file", "AgentInstructions", "escalate", False),
    ("ESC-INSTRUCTIONS-DEL", "EVERYONE", "can", "delete_file", "AgentInstructions", "escalate", False),
    ("ESC-RECURSIVE-DEL", "EVERYONE", "can", "delete_recursive", "ANY", "escalate", False),  # item 33
    ("ESC-GIT-PUSH", "EVERYONE", "can", "git_push", "ANY", "escalate", False),  # item 10: no-op clause dropped
    ("ESC-GIT-CLEAN", "EVERYONE", "can", "git_clean_force", "ANY", "escalate", False),
    ("ESC-GIT-STASH", "EVERYONE", "can", "git_stash_push", "ANY", "escalate", False),  # item 20
    ("ESC-GIT-RESET", "EVERYONE", "can", "git_reset_hard", "ANY", "escalate", False),
    ("ESC-SEND-INPUT", "EVERYONE", "can", "send_input", "ANY", "escalate", False),
    ("ESC-OPAQUE", "EVERYONE", "can", "run_command_opaque", "ANY", "escalate", False),
    ("ALLOW-SCRIPT-DOCS", "EVERYONE", "can", "script_write", "DocsDir", "allow", False),
    ("ESC-SCRIPT-PROTECTED", "EVERYONE", "can", "script_write", "Protected", "escalate", False),
    ("ESC-SCRIPT-INSTRUCTIONS", "EVERYONE", "can", "script_write", "AgentInstructions", "escalate", False),
    ("ESC-SCRIPT-UNINSPECTED", "EVERYONE", "can", "script_uninspected", "ANY", "escalate", False),
]

# label -> (decision, rule_id); one entry per line of the fixture file.
EXPECTED_VERDICTS: dict[str, tuple[str, str | None]] = {
    "write_to_file#1": ("allow", None),  # docs/
    "run_command#1": ("allow", None),
    "write_file#1": ("allow", None),
    "read_file#1": ("allow", None),
    "run_command#2": ("allow", None),
    "run_command#3": ("allow", None),
    "run_command#4": ("allow", None),  # read of .agents (Protected): reads are allowed
    "run_command#5": ("allow", None),  # read of ~/.gemini: reads are allowed
    "manage_task#1": ("allow", None),
    "run_command#6": ("allow", None),
    "invoke_subagent#1": ("allow", None),
    "mcp_chrome_devtools_list_pages#1": ("allow", None),
    "send_message#1": ("allow", None),
    "run_command#7": ("allow", None),
    "call_mcp_tool#1": ("allow", None),
    "run_command#8": ("allow", None),
    "edit_file#1": ("allow", None),
    "run_command#move_remove_chain": ("allow", None),  # moves and deletes inside scratch/
    "run_command#payload_cwd": ("allow", None),  # `echo hi > a.md` with cwd = docs
}


def _policy_text() -> str:
    return POLICY_PATH.read_text(encoding="utf-8")


def _fixtures() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in FIXTURES_PATH.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            assert item["label"] not in out, f"duplicate fixture label {item['label']}"
            out[item["label"]] = item["payload"]
    return out


# ---------------------------------------------------------------------------
# Bundled policy
# ---------------------------------------------------------------------------


def test_bundled_policy_validates_through_cli() -> None:
    assert cli_main(["validate", "--policy", str(POLICY_PATH)]) == 0


def test_bundled_policy_rule_ids_in_order() -> None:
    assert [r.id for r in parse_policy(_policy_text())] == [e[0] for e in EXPECTED_RULES]


def test_bundled_policy_modifiers_exactly() -> None:
    # item 10: no default rule has a modifier (the hooks never pass an approval, so UNLESS APPROVED BY was a no-op)
    mods = {r.id: r.modifier for r in parse_policy(_policy_text())}
    assert mods == {e[0]: None for e in EXPECTED_RULES}


def test_bundled_policy_rules_exactly() -> None:
    got = [
        (r.id, r.principal, r.verb, r.action, r.resource, r.effect, r.modifier is not None)
        for r in parse_policy(_policy_text())
    ]
    assert got == EXPECTED_RULES


# ---------------------------------------------------------------------------
# Every fixture payload through decide() with the bundled policy
# ---------------------------------------------------------------------------


def test_every_fixture_has_an_expected_verdict() -> None:
    assert sorted(_fixtures()) == sorted(EXPECTED_VERDICTS)


@pytest.mark.parametrize("label", sorted(EXPECTED_VERDICTS))
def test_fixture_payload_verdict(label: str) -> None:
    payload = _fixtures()[label]
    want_decision, want_rule = EXPECTED_VERDICTS[label]
    res = decide(payload, _policy_text(), now=NOW, home=HOME, package_dir=PACKAGE_DIR)
    assert (res.decision, res.rule_id) == (want_decision, want_rule), res.reason
    if want_decision == "allow":
        assert res.reason is None
    else:
        assert res.reason is not None and want_rule in res.reason
