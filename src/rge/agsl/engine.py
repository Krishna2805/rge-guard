"""Policy evaluation engine: indexes and evaluates AGSL rules against PolicyQuery."""

from __future__ import annotations

import threading
from collections import defaultdict

from rge.agsl.rules import Rule
from rge.shared.models import PolicyDecision, PolicyQuery


class PolicyEngine:
    """Evaluate queries against an ordered set of AGSL rules.

    Priority order: deny > escalate > allow. Default when no rule matches:
    ``default_decision`` (``'allow'`` by default). On unexpected error: fail-close deny.
    """

    # Higher priority wins.
    _PRIORITY: dict[str, int] = {
        'allow': 0,
        'escalate': 1,
        'deny': 2,
    }

    def __init__(self, rules: list[Rule], default_decision: str = "allow") -> None:
        self._lock = threading.Lock()
        self._rules: list[Rule] = list(rules)
        self.default_decision: str = default_decision
        self._build_index(rules)

    @property
    def rules(self) -> list[Rule]:
        with self._lock:
            return list(self._rules)

    def reload(self, rules: list[Rule]) -> None:
        """Atomically replace the active ruleset."""
        with self._lock:
            self._rules = list(rules)
            self._build_index(rules)

    def governs(self, principal: str, action: str) -> bool:
        """Return True if a rule for `action` matches `principal` or 'EVERYONE' (always True if default is 'deny')."""
        if self.default_decision == "deny":
            return True
        with self._lock:
            for (act, _), r_list in self._index.items():
                if act == action:
                    for r in r_list:
                        if r.principal in (principal, "EVERYONE"):
                            return True
        return False

    def _build_index(self, rules: list[Rule]) -> None:
        index: dict[tuple[str, str], list[Rule]] = defaultdict(list)
        for rule in rules:
            index[(rule.action, rule.resource)].append(rule)
        # Plain dict avoids accidental auto-vivification.
        self._index: dict[tuple[str, str], list[Rule]] = dict(index)

    def check(self, query: PolicyQuery) -> PolicyDecision:
        """Evaluate `query` against matching rules; returns fail-close deny on unexpected errors."""
        try:
            return self._evaluate(query)
        except Exception as exc:
            return PolicyDecision(
                decision='deny',
                policy_ids=[],
                message=f"Fail-close: unexpected error during evaluation - {exc}",
            )

    def _evaluate(self, query: PolicyQuery) -> PolicyDecision:
        with self._lock:
            index = dict(self._index)  # shallow copy under lock

        candidates: list[Rule] = []
        if query.resource == 'ANY':
            # When query resource is 'ANY', deny/escalate match across all resources; allow only when rule is 'ANY'.
            for (act, res), r_list in index.items():
                if act == query.action:
                    for r in r_list:
                        if res == 'ANY' or r.effect in ('deny', 'escalate'):
                            candidates.append(r)
        else:
            candidates.extend(index.get((query.action, query.resource), []))
            candidates.extend(index.get((query.action, 'ANY'), []))

        best: PolicyDecision | None = None
        best_priority: int = -1
        best_specificity: int = -1

        for rule in candidates:
            if rule.matches(query):
                dec = rule.decision(query)
                pri = self._PRIORITY.get(dec.decision, 0)
                # Specificity: explicit principal (2) over EVERYONE (1) + explicit resource (2) over ANY (1).
                w_s = 1 if rule.principal == 'EVERYONE' else 2
                w_r = 1 if rule.resource == 'ANY' else 2
                spec = w_s + w_r

                if (pri, spec) > (best_priority, best_specificity):
                    best = dec
                    best_priority = pri
                    best_specificity = spec
                    if pri == 2 and spec == 4:  # fast path: deny with max specificity cannot be beaten
                        return best

        if best is not None:
            return best

        return PolicyDecision(
            decision=self.default_decision,
            policy_ids=[],
            message=f'Default: no matching rule - {self.default_decision}',
        )
