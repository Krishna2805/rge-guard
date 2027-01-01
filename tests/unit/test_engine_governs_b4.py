"""PolicyEngine.governs() (batch 4: replaces tests/unit/test_phase1c.py::test_policy_engine_governs,
removed with the AutoGen monitor in 233e859)."""

from __future__ import annotations

import pytest

from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy

RULES = (
    "RULE R1 : SupportAgent cannot issueRefund ON ANY -> deny ;\n"
    "RULE R2 : EVERYONE cannot delegateTask ON ANY -> deny ;\n"
    "RULE R3 : SupportAgent can readTicket ON Tickets -> allow ;\n"
)


@pytest.fixture()
def engine() -> PolicyEngine:
    return PolicyEngine(rules=parse_policy(RULES))


def test_explicit_principal_is_governed(engine: PolicyEngine) -> None:
    assert engine.governs("SupportAgent", "issueRefund") is True


def test_other_principal_on_explicit_rule_is_not_governed(engine: PolicyEngine) -> None:
    assert engine.governs("BillingAgent", "issueRefund") is False


@pytest.mark.parametrize("principal", ["SupportAgent", "WorkerAgent", "AntigravityAgent"])
def test_everyone_rule_governs_any_principal(engine: PolicyEngine, principal: str) -> None:
    assert engine.governs(principal, "delegateTask") is True


def test_resource_does_not_limit_governs(engine: PolicyEngine) -> None:
    # R3 names one resource; governs() asks only about principal and action.
    assert engine.governs("SupportAgent", "readTicket") is True
    assert engine.governs("BillingAgent", "readTicket") is False


@pytest.mark.parametrize("principal", ["SupportAgent", "Anyone"])
def test_unknown_action_is_not_governed(engine: PolicyEngine, principal: str) -> None:
    assert engine.governs(principal, "lookupOrder") is False


def test_action_name_must_match_exactly(engine: PolicyEngine) -> None:
    assert engine.governs("SupportAgent", "issuerefund") is False
    assert engine.governs("SupportAgent", "issueRefundX") is False


def test_default_deny_governs_everything() -> None:
    engine = PolicyEngine(rules=parse_policy(RULES), default_decision="deny")
    assert engine.governs("BillingAgent", "issueRefund") is True
    assert engine.governs("Anyone", "lookupOrder") is True


def test_empty_policy_governs_nothing_under_default_allow() -> None:
    assert PolicyEngine(rules=[]).governs("Anyone", "issueRefund") is False
