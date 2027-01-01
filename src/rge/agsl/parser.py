"""AGSL parser — transforms AGSL policy text into ``list[Rule]`` (no file I/O)."""

from __future__ import annotations

import pathlib
from typing import Any

from lark import Lark, Transformer, UnexpectedInput, Token
from lark.exceptions import VisitError

from rge.agsl.rules import Rule
from rge.shared.exceptions import PolicyLoadError


class AGSLParseError(PolicyLoadError):
    """Raised for AGSL syntax errors, with the offending line number."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.line = line
        if line is not None:
            message = f"Line {line}: {message}"
        super().__init__(message)


class AGSLSemanticError(PolicyLoadError):
    """Raised for AGSL semantic errors (e.g. duplicate rule IDs, incompatible verb/effect)."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.line = line
        if line is not None:
            message = f"Line {line}: {message}"
        super().__init__(message)


_GRAMMAR_PATH = pathlib.Path(__file__).with_name("grammar.lark")

_parser = Lark(
    _GRAMMAR_PATH.read_text(encoding="utf-8"),
    parser="lalr",
    propagate_positions=True,
)
_TERMINALS = {t.name: t for t in _parser.terminals}


def _explain(exc: UnexpectedInput, text: str) -> str:
    """The error in the words of the rule language: what stands there and what may stand there."""
    names = set(getattr(exc, "accepts", None) or getattr(exc, "expected", None) or getattr(exc, "allowed", None) or ())
    words = []
    for name in sorted(names):
        term = _TERMINALS.get(name)
        if term is not None and type(term.pattern).__name__ == "PatternStr":
            words.append(term.pattern.value)
        elif name != "$END":
            words.append({"INT": "a number", "TIME_LITERAL": "a time such as 09:00"}.get(name, "a name"))
    token = getattr(exc, "token", None)
    if token is not None:
        found = "the end of the file" if token.type == "$END" else f"'{token}'"
    else:
        found = f"the character '{text[exc.pos_in_stream]}'" if exc.pos_in_stream is not None and exc.pos_in_stream < len(text) else "this"
    column = getattr(exc, "column", None)
    hint = " (the words of the language are case-sensitive)" if token is not None and (
        str(token) not in words and str(token).lower() in {w.lower() for w in words}) else ""
    return f"{found} at column {column} does not fit here; expected {' or '.join(words) or 'something else'}{hint}"


_VERB_EFFECT_MAP: dict[str, set[str]] = {
    "can":    {"allow", "escalate"},
    "cannot": {"deny"},
    "must":   {"escalate"},
}


class _AGSLTransformer(Transformer):
    """Convert a Lark parse tree into a flat list of :class:`Rule` objects."""

    def start(self, items: list[Rule]) -> list[Rule]:
        return items

    def rule(self, items: list[Any]) -> Rule:
        rule_id = str(items[0])
        principal: str = items[1]
        verb: str = items[2]
        action: str = items[3]
        resource: str = items[4]
        effect: str = items[5]
        modifiers: list[dict] = items[6:]

        allowed_effects = _VERB_EFFECT_MAP.get(verb, set())
        if effect not in allowed_effects:
            line = items[0].line if hasattr(items[0], "line") else None
            raise AGSLSemanticError(
                f"Verb '{verb}' is incompatible with effect '{effect}' "
                f"in rule '{rule_id}'. "
                f"Allowed effects for '{verb}': {sorted(allowed_effects)}",
                line=line,
            )

        # Merge modifiers (e.g. AFTER + BEFORE into temporal_mod) while rejecting duplicates.
        merged_modifier: dict | None = None
        if modifiers:
            merged_modifier = {}
            for mod in modifiers:
                for key, val in mod.items():
                    if key in merged_modifier and isinstance(val, dict):
                        overlap = set(merged_modifier[key]) & set(val)
                        if overlap:
                            line = items[0].line if hasattr(items[0], "line") else None
                            raise AGSLSemanticError(
                                f"Duplicate modifier clause in rule '{rule_id}': "
                                f"'{key}' sub-key(s) {sorted(overlap)} specified more than once",
                                line=line,
                            )
                        merged_modifier[key].update(val)
                    elif key in merged_modifier:
                        line = items[0].line if hasattr(items[0], "line") else None
                        raise AGSLSemanticError(
                            f"Duplicate modifier clause in rule '{rule_id}': "
                            f"'{key}' specified more than once",
                            line=line,
                        )
                    else:
                        merged_modifier[key] = val

        if effect == "allow" and merged_modifier and "approval_mod" in merged_modifier:
            if merged_modifier["approval_mod"].get("negative"):
                line = items[0].line if hasattr(items[0], "line") else None
                raise AGSLSemanticError(
                    f"Effect 'allow' cannot be combined with 'UNLESS APPROVED BY' in rule '{rule_id}'",
                    line=line,
                )

        return Rule(
            id=rule_id,
            principal=principal,
            verb=verb,
            action=action,
            resource=resource,
            effect=effect,
            modifier=merged_modifier,
        )

    def principal_everyone(self, _items: list) -> str:
        return "EVERYONE"

    def principal_named(self, items: list) -> str:
        return str(items[0])

    def verb_can(self, _items: list) -> str:
        return "can"

    def verb_cannot(self, _items: list) -> str:
        return "cannot"

    def verb_must(self, _items: list) -> str:
        return "must"

    def action(self, items: list) -> str:
        return str(items[0])

    def resource_any(self, _items: list) -> str:
        return "ANY"

    def resource_named(self, items: list) -> str:
        return str(items[0])

    def effect_allow(self, _items: list) -> str:
        return "allow"

    def effect_deny(self, _items: list) -> str:
        return "deny"

    def effect_escalate(self, _items: list) -> str:
        return "escalate"

    def modifier(self, items: list) -> dict:
        return items[0]

    def when_approved_by(self, items: list) -> dict:
        approver = str(items[0])
        return {"approval_mod": {"approver": approver}}

    def unless_approved_by(self, items: list) -> dict:
        approver = str(items[0])
        return {"approval_mod": {"approver": approver, "negative": True}}

    def threshold_mod(self, items: list) -> dict:
        action_name = str(items[0])
        limit = int(items[1])
        return {"threshold_mod": {"action": action_name, "limit": limit}}

    def temporal_mod(self, items: list) -> dict:
        return items[0]

    def temporal_after(self, items: list) -> dict:
        time_str = str(items[0])
        return {"temporal_mod": {"after": time_str}}

    def temporal_before(self, items: list) -> dict:
        time_str = str(items[0])
        return {"temporal_mod": {"before": time_str}}


_transformer = _AGSLTransformer()


def parse_policy(text: str) -> list[Rule]:
    """Parse AGSL policy text and return validated Rule objects.

    Raises AGSLParseError on syntax errors or AGSLSemanticError on semantic errors.
    """
    try:
        tree = _parser.parse(text)
    except UnexpectedInput as exc:
        raise AGSLParseError(f"Syntax error: {_explain(exc, text)}", line=getattr(exc, "line", None)) from exc

    first: dict[str, int | None] = {}
    for rule_id in tree.scan_values(lambda v: isinstance(v, Token) and v.type == "RULE_ID"):
        if str(rule_id) in first:  # checked here, because a finished Rule no longer knows its line
            raise AGSLSemanticError(f"Duplicate rule ID '{rule_id}' (first used in line {first[str(rule_id)]})", line=rule_id.line)
        first[str(rule_id)] = rule_id.line

    try:
        return _transformer.transform(tree)
    except VisitError as exc:
        # Unwrap transformer exceptions from Lark's VisitError.
        if isinstance(exc.orig_exc, (AGSLSemanticError, AGSLParseError)):
            raise exc.orig_exc from exc
        raise  # pragma: no cover

