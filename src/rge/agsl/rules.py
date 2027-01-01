"""AGSL Rule model and modifier evaluation."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Optional

if TYPE_CHECKING:
    from rge.shared.models import PolicyDecision, PolicyQuery


@dataclass
class Rule:
    id: str
    principal: str
    verb: Literal['can', 'cannot', 'must']
    action: str
    resource: str
    effect: Literal['allow', 'deny', 'escalate']
    modifier: Optional[dict] = None

    def matches(self, query: 'PolicyQuery') -> bool:
        """Return True if principal, action, resource, and all modifiers match *query*."""
        if self.principal != 'EVERYONE' and self.principal != query.agent_id:
            return False

        if self.action != query.action:
            return False

        if self.resource != 'ANY' and self.resource != query.resource:
            # Unspecified query resource ('ANY'): deny/escalate match all scopes; allow matches 'ANY' only.
            if not (query.resource == 'ANY' and self.effect in ('deny', 'escalate')):
                return False

        if self.modifier:
            if not self._check_modifiers(query):
                return False

        return True

    def decision(self, query: 'PolicyQuery') -> 'PolicyDecision':
        from rge.shared.models import PolicyDecision

        return PolicyDecision(
            decision=self.effect,
            policy_ids=[self.id],
            message=f"Rule {self.id}: {self.effect} {query.action} on {query.resource}",
        )

    def _check_modifiers(self, query: 'PolicyQuery') -> bool:
        """All present modifiers must pass for the rule to match."""
        mod = self.modifier
        if mod is None:
            return True

        if 'approval_mod' in mod:
            if not self._check_approval(query, mod['approval_mod']):
                return False

        if 'threshold_mod' in mod:
            if not self._check_threshold(query, mod['threshold_mod']):
                return False

        if 'temporal_mod' in mod:
            if not self._check_temporal(query, mod['temporal_mod']):
                return False

        return True

    @staticmethod
    def _check_approval(query: 'PolicyQuery', approval_mod: dict) -> bool:
        """Check approval_state[approver] (inverted when negative=True)."""
        approver: str = approval_mod['approver']
        approval_state = query.context.get('approval_state', {})
        is_approved = bool(approval_state.get(approver, False))
        if approval_mod.get('negative', False):
            return not is_approved
        return is_approved

    @staticmethod
    def _check_threshold(query: 'PolicyQuery', threshold_mod: dict) -> bool:
        """Check action_counts[action] >= limit."""
        act: str = threshold_mod['action']
        limit: int = threshold_mod['limit']
        action_counts = query.context.get('action_counts', {})
        return action_counts.get(act, 0) >= limit

    @staticmethod
    def _check_temporal(query: 'PolicyQuery', temporal_mod: dict) -> bool:
        """Check query.context['timestamp'] (never datetime.now()) against HH:MM bounds.

        after is inclusive (>=), before is exclusive (<). Normal window (after < before) uses
        conjunction; midnight-crossing (after >= before) uses disjunction.
        """
        ts: datetime.datetime = query.context['timestamp']
        if query.context.get('strict_utc', False) or query.context.get('strict_utc_temporal', False):
            if ts.tzinfo is None:
                raise ValueError("Naive timestamp rejected under strict_utc temporal policy")
            current_time: datetime.time = ts.astimezone(datetime.timezone.utc).time()
        else:
            current_time: datetime.time = ts.time()

        has_after = 'after' in temporal_mod
        has_before = 'before' in temporal_mod

        if has_after and has_before:
            after_time = datetime.time.fromisoformat(temporal_mod['after'])
            before_time = datetime.time.fromisoformat(temporal_mod['before'])
            if after_time >= before_time:
                # Midnight-crossing: disjunction
                return current_time >= after_time or current_time < before_time
            else:
                # Normal window: conjunction
                return current_time >= after_time and current_time < before_time

        if has_after:
            after_time = datetime.time.fromisoformat(temporal_mod['after'])
            if current_time < after_time:
                return False

        if has_before:
            before_time = datetime.time.fromisoformat(temporal_mod['before'])
            if current_time >= before_time:
                return False

        return True
