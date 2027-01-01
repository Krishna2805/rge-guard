from __future__ import annotations


from rge.agsl.engine import PolicyEngine
from rge.agsl.rules import Rule
from rge.shared.models import PolicyQuery, make_default_context


# ====================================================================== #
# MUT-ENGINE-024: Specificity Tie-Breaking Weights                       #
# ====================================================================== #

def test_kill_mut_engine_024_specificity_tie_breaker():
    """Verify tie-breaking between explicit principal + ANY resource vs EVERYONE + explicit resource.

    Rule 1 (RULE_AGENT_ANY):
      principal='DevAgent' (w_s = 2), resource='ANY' (w_r = 1) -> S(r) = 3
    Rule 2 (RULE_EVERYONE_PROD):
      principal='EVERYONE' (w_s = 1), resource='Prod' (w_r = 2) -> S(r) = 3

    In the standard engine: both have priority 2 (deny) and specificity 3.
    When query has resource='ANY', both rules match conservatively.
    Candidate evaluation evaluates RULE_AGENT_ANY first.
    Because RULE_EVERYONE_PROD ties with (2, 3) rather than strictly exceeding it,
    RULE_AGENT_ANY remains best, reporting ['RULE_AGENT_ANY'].

    Under MUT-ENGINE-024: w_r for explicit resource is mutated from 2 to 3.
    RULE_EVERYONE_PROD achieves S(r) = 1 + 3 = 4, which exceeds (2, 3) and mistakenly
    overtakes RULE_AGENT_ANY, reporting ['RULE_EVERYONE_PROD'].
    """
    rule_agent_any = Rule(
        id="RULE_AGENT_ANY",
        principal="DevAgent",
        verb="cannot",
        action="deploy",
        resource="ANY",
        effect="deny",
    )
    rule_everyone_prod = Rule(
        id="RULE_EVERYONE_PROD",
        principal="EVERYONE",
        verb="cannot",
        action="deploy",
        resource="Prod",
        effect="deny",
    )

    engine = PolicyEngine([rule_agent_any, rule_everyone_prod])
    query = PolicyQuery(
        agent_id="DevAgent",
        action="deploy",
        resource="ANY",
        context=make_default_context(),
    )
    decision = engine.check(query)

    assert decision.decision == "deny"
    assert decision.policy_ids == ["RULE_AGENT_ANY"]

