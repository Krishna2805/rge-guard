"""Which default rules a custom rule file leaves uncovered.

A project rule file replaces RGE's defaults instead of adding to them. This is a rule-presence check, not a proof
of equal behaviour: a default counts as covered when the custom file has a rule of any effect for the same action
on the same resource or on ``ANY`` (or, for a default on ``ANY``, a deny/ask rule on any resource), for a matching
principal (``EVERYONE`` or the host's agent name), with no time window (``WHEN TIME``; ``UNLESS APPROVED BY`` always
applies in hook mode). Check ``policy_support`` first: an unsupported file is not evaluated at all.
"""

from __future__ import annotations

from typing import Any, Callable, Optional, Sequence


def _applies(principal: str, principals: Sequence[str]) -> bool:
    return principal == "EVERYONE" or principal in principals


def _covers(rule: Any, default: Any) -> bool:
    if rule.action != default.action:
        return False
    if rule.resource in (default.resource, "ANY"):
        return True
    return default.resource == "ANY" and rule.effect in ("deny", "escalate")


def _time_bounded(rule: Any) -> bool:
    """True if a `WHEN TIME` window does not always hold (equal bounds or `AFTER 00:00` alone match at all times)."""
    tm = (rule.modifier or {}).get("temporal_mod")
    if not tm:
        return False
    import datetime as _dt
    after = _dt.time.fromisoformat(tm["after"]) if "after" in tm else None
    before = _dt.time.fromisoformat(tm["before"]) if "before" in tm else None
    if after is not None and before is not None and after == before:
        return False
    return not (after == _dt.time(0, 0) and before is None)


def missing_defaults(custom: Sequence[Any], defaults: Sequence[Any], principals: Sequence[str]) -> list[Any]:
    """The default rules no rule of ``custom`` covers (see the module text)."""
    usable = [r for r in custom if _applies(r.principal, principals) and not _time_bounded(r)]
    # the README.md rules are an example to change or delete, so nobody has to have them
    return [d for d in defaults if not d.id.startswith("ESC-README-") and not any(_covers(r, d) for r in usable)]


def rule_line(rule: Any, default_text: str) -> str:
    """The text of a default rule as written in its rule file (for 'add this line' messages)."""
    for line in default_text.splitlines():
        if line.strip().startswith(f"RULE {rule.id} ") or line.strip().startswith(f"RULE {rule.id}:"):
            return line.strip()
    return f"RULE {rule.id} : {rule.principal} {rule.verb} {rule.action} ON {rule.resource} -> {rule.effect} ;"


def describe(rule: Any, builtin: Optional[Callable[[str, str], Optional[str]]] = None) -> str:
    """Format `ID (action ON resource -> effect)` plus what the hook does when no rule matches."""
    text = f"{rule.id} ({rule.action} ON {rule.resource} -> {rule.effect})"
    if builtin is not None and builtin(rule.action, rule.resource):
        text += ": now asks (built-in)" if rule.effect == "allow" else ": still asks (built-in)"
    elif rule.effect != "allow":
        text += ": now allowed"
    return text


QUALIFIER = "what RGE decides for such a call when no other rule in the file matches it"
