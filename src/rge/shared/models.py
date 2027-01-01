"""Shared data models for RGE: GovernanceContext, PolicyQuery, PolicyDecision, and PolicyEngineProtocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Literal, Protocol, TypedDict

from rge.shared.exceptions import ValidationError


_VALID_DECISIONS = frozenset({'allow', 'deny', 'escalate'})

_GOVERNANCE_CONTEXT_KEYS = frozenset({
    'timestamp', 'risk_score', 'approval_state',
    'delegation_depth', 'action_counts', 'extra',
})


class GovernanceContext(TypedDict):
    """Runtime context attached to every PolicyQuery.

    Hooks and the AGSL CLI build it with make_default_context(); hooks keep no
    session state, so approval_state and action_counts are always empty there.
    """
    timestamp: datetime                # local wall-clock time
    risk_score: float                  # 0.0-100.0, default 0.0 if unknown
    approval_state: Dict[str, bool]    # {approver_agent_id: True/False}
    delegation_depth: int              # delegation hops so far
    action_counts: Dict[str, int]      # {action_type: count_this_session}
    extra: Dict[str, Any]             # scenario-specific data


def make_default_context(**overrides: Any) -> GovernanceContext:
    """Create a GovernanceContext with defaults; overrides are validated and risk_score is clamped to [0.0, 100.0]."""
    unknown_keys = set(overrides.keys()) - _GOVERNANCE_CONTEXT_KEYS
    if unknown_keys:
        raise ValidationError(
            f"Unknown GovernanceContext keys: {unknown_keys}. "
            f"Valid keys: {sorted(_GOVERNANCE_CONTEXT_KEYS)}"
        )

    if 'risk_score' in overrides:
        score = float(overrides['risk_score'])
        overrides['risk_score'] = max(0.0, min(100.0, score))

    ctx: GovernanceContext = {
        'timestamp': datetime.now().astimezone(),  # rule times are local
        'risk_score': 0.0,
        'approval_state': {},
        'delegation_depth': 0,
        'action_counts': {},
        'extra': {},
    }
    ctx.update(overrides)  # type: ignore[typeddict-item]
    return ctx


@dataclass
class PolicyQuery:
    """Query sent from a hook or the CLI to the policy engine. Raises ValidationError on blank fields."""
    agent_id: str
    action: str
    resource: str
    context: GovernanceContext

    def __post_init__(self) -> None:
        if not isinstance(self.agent_id, str) or not self.agent_id.strip():
            raise ValidationError(
                "PolicyQuery.agent_id must be a non-empty string, "
                f"got {self.agent_id!r}"
            )
        if not isinstance(self.action, str) or not self.action.strip():
            raise ValidationError(
                "PolicyQuery.action must be a non-empty string, "
                f"got {self.action!r}"
            )
        if not isinstance(self.resource, str) or not self.resource.strip():
            raise ValidationError(
                "PolicyQuery.resource must be a non-empty string, "
                f"got {self.resource!r}"
            )


@dataclass
class PolicyDecision:
    """Decision returned from the policy engine ('allow', 'deny', or 'escalate')."""
    decision: Literal['allow', 'deny', 'escalate']
    policy_ids: List[str] = field(default_factory=list)
    message: str = ''

    def __post_init__(self) -> None:
        if self.decision not in _VALID_DECISIONS:
            raise ValidationError(
                f"PolicyDecision.decision must be one of "
                f"{sorted(_VALID_DECISIONS)}, got {self.decision!r}"
            )


class PolicyEngineProtocol(Protocol):
    """Structural interface for policy engines (see rge.agsl.engine.PolicyEngine)."""

    def check(self, query: PolicyQuery) -> PolicyDecision:
        ...

    def reload(self, rules: list) -> None:
        ...
