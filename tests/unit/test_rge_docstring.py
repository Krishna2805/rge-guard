"""Tests for AGSL docstring correctness, syntax claims, and parser error constraints."""

from __future__ import annotations

import re
import pytest

import rge
from rge.agsl.parser import AGSLParseError, AGSLSemanticError, parse_policy


DOCSTRING_RULE_EXAMPLES = [
    "RULE R1 : DevOpsAgent cannot deploy ON ProductionSystem -> deny ;",
    "RULE EX1 : Agent can read ON ANY -> allow ;",
    "RULE EX2 : Agent can act ON ANY -> escalate WHEN act COUNT >= 2 ;",
    "RULE EX3 : Agent cannot write ON Protected -> deny ;",
    "RULE EX4 : Agent must push ON ANY -> escalate ;",
    "RULE EX5 : Agent must push ON ANY -> escalate UNLESS APPROVED BY Supervisor ;",
    "RULE EX6 : Agent can act ON ANY -> escalate WHEN APPROVED BY Lead ;",
    "RULE EX7 : Agent cannot act ON ANY -> deny WHEN TIME AFTER 18:00 ;",
    "RULE EX8 : Agent cannot act ON ANY -> deny WHEN TIME BEFORE 09:00 ;",
]


@pytest.mark.parametrize("rule_text", DOCSTRING_RULE_EXAMPLES)
def test_docstring_rule_examples_parse(rule_text: str) -> None:
    """Verify that all rule examples presented in the docstring parse successfully."""
    rules = parse_policy(rule_text)
    assert len(rules) == 1


@pytest.mark.parametrize(
    "rule_text,expected_exc,error_substring",
    [
        (
            "RULE NEG1 : Agent can act ON Res -> deny ;",
            AGSLSemanticError,
            "Verb 'can' is incompatible with effect 'deny'",
        ),
        (
            "RULE NEG2 : Agent cannot act ON Res -> allow ;",
            AGSLSemanticError,
            "Verb 'cannot' is incompatible with effect 'allow'",
        ),
        (
            "RULE NEG3 : Agent can act ON Res -> allow UNLESS APPROVED BY Supervisor ;",
            AGSLSemanticError,
            "Effect 'allow' cannot be combined with 'UNLESS APPROVED BY'",
        ),
        (
            "RULE NEG4 : Agent must act ON Res -> escalate WHEN APPROVED BY A UNLESS APPROVED BY B ;",
            AGSLSemanticError,
            "Duplicate modifier clause",
        ),
    ],
)
def test_parser_semantic_negative_constraints(
    rule_text: str,
    expected_exc: type[Exception],
    error_substring: str,
) -> None:
    """Verify negative semantic constraints documented in the package docstring."""
    with pytest.raises(expected_exc) as exc_info:
        parse_policy(rule_text)
    assert error_substring in str(exc_info.value)


def test_temporal_hh_mm_accepted() -> None:
    """Verify that temporal bounds using HH:MM format are accepted by the parser."""
    policy = (
        "RULE T1 : Agent cannot act ON Res -> deny WHEN TIME AFTER 17:00 ;\n"
        "RULE T2 : Agent cannot act ON Res -> deny WHEN TIME BEFORE 09:00 ;\n"
    )
    rules = parse_policy(policy)
    assert len(rules) == 2


def test_temporal_hh_mm_ss_rejected_by_grammar() -> None:
    """Verify that temporal bounds specifying seconds (HH:MM:SS) are rejected by the grammar."""
    policy = "RULE T_BAD : Agent cannot act ON Res -> deny WHEN TIME AFTER 17:00:00 ;"
    with pytest.raises(AGSLParseError) as exc_info:
        parse_policy(policy)
    assert "Syntax error" in str(exc_info.value) or "Unexpected token" in str(exc_info.value)


def test_extracted_docstring_rules_all_valid() -> None:
    """Verify that all complete AGSL rules embedded in rge.__doc__ parse cleanly."""
    doc = rge.__doc__ or ""
    # Extract rules matching RULE <id> : ... ;
    matches = re.findall(r"RULE\s+[A-Za-z0-9_-]+\s*:[^;\n]+;", doc)
    assert len(matches) > 0, "No rule examples found in rge.__doc__"
    for rule in matches:
        parsed = parse_policy(rule)
        assert len(parsed) == 1
