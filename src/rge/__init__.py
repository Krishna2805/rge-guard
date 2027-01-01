"""
RGE Guard (package rge-guard; Python package rge; formerly Runtime Governance Engine).

RGE is a declarative policy engine and agent hook gateway for governing AI coding agents.
It intercepts agent tool calls at runtime and enforces AGSL security policies before tool execution.

AGSL Rule Syntax Summary:
    Every rule has the following shape:
        RULE <id> : <principal> <verb> <action> ON <resource> -> <effect> [modifiers] ;

    Allowed verb and effect pairings:
        - can -> allow or escalate
        - cannot -> deny
        - must -> escalate

    Wildcards:
        - Principal wildcard: EVERYONE (matches any principal identifier)
        - Resource wildcard: ANY (matches any resource target)
        - Actions have no wildcard; every action must be explicitly named.

    Resources:
        - Resource identifiers are exact names or path strings without glob expansion.

    Modifiers:
        - Approvals: WHEN APPROVED BY <name> and UNLESS APPROVED BY <name>
          (only one approval clause per rule is accepted; UNLESS APPROVED BY is rejected with allow)
        - Thresholds: WHEN <action> COUNT >= <limit>
        - Temporal: WHEN TIME AFTER <HH:MM> and/or WHEN TIME BEFORE <HH:MM>

    Evaluation Precedence:
        - deny overrides escalate, which overrides allow.
        - When no rule matches an incoming query, evaluation defaults to allow.

Governance Boundary:
    The engine governs only tool calls and the actions reported by the adapter.
    Internal model reflections, non-tool processes, and unmapped actions cannot be governed.

Quickstart Example:
    >>> from rge import parse_policy, PolicyEngine, PolicyQuery, make_default_context
    >>> policy = "RULE R1 : DevOpsAgent cannot deploy ON ProductionSystem -> deny ;"
    >>> engine = PolicyEngine(rules=parse_policy(policy))
    >>> query = PolicyQuery(
    ...     agent_id="DevOpsAgent",
    ...     action="deploy",
    ...     resource="ProductionSystem",
    ...     context=make_default_context(),
    ... )
    >>> decision = engine.check(query)
    >>> decision.decision
    'deny'
"""

from __future__ import annotations

from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy
from rge.shared.models import PolicyDecision, PolicyQuery, make_default_context

__version__ = "0.1.0"

__all__ = [
    "parse_policy",
    "PolicyEngine",
    "PolicyQuery",
    "PolicyDecision",
    "make_default_context",
    "__version__",
]
