"""Tests for V1b-4 ITEM 1: narrow git commit-message token strip to message-taking subcommands."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import rge.agy.adapter as adapter_mod
from rge.agsl.parser import parse_policy
from rge.agy.adapter import Query, adapt
from rge.agy.hook import decide
from rge.agy.paths import PathConfig
from tests.docs_rules import DOCS_RULES_FILE

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_POLICY_PATH = DOCS_RULES_FILE
WS = "c:/files/coding/rge-agy-demo"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 11, 6, 0, tzinfo=timezone.utc)


def _cfg() -> PathConfig:
    return PathConfig(
        workspace_roots=(WS,),
        docs_dir_names=("docs",),
        hook_dirs=("c:/files/coding/rge-agy-hook",),
        governance_dirs=(PKG_DIR,),
        ide_user_dir=f"{HOME}/.gemini",
    )


def _payload(cmd: str) -> dict[str, Any]:
    return {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [WS],
        "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/57eb3618",
        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
    }


def _assert_all_parsable(queries: tuple[Query, ...]) -> None:
    for q in queries:
        rules = parse_policy(f"RULE T : EVERYONE can {q.action} ON {q.resource} -> allow ;")
        assert len(rules) == 1
        assert rules[0].action == q.action
        assert rules[0].resource == q.resource


@pytest.mark.parametrize(
    "cmd",
    [
        "git checkout -m docs/x.md",
        "git checkout -m -- docs/x.md",
        # V1c: -C now sets git's working directory, so -C repo would mean repo/docs (not the top-level DocsDir)
        "git -C . checkout -m docs/x.md",
    ],
)
def test_checkout_m_emits_docs_write_file(cmd: str) -> None:
    res = adapt(_payload(cmd), _cfg())
    assert any(q.action == "write_file" and q.resource == "DocsDir" for q in res.queries), (
        f"Expected write_file ON DocsDir in {res.queries!r} for {cmd!r}"
    )
    assert any(q.action == "git_checkout" and q.resource == "ANY" for q in res.queries)
    assert Query("run_command", "ANY", "ANY") in res.queries
    _assert_all_parsable(res.queries)


@pytest.mark.parametrize(
    "cmd,expected_sub_action",
    [
        ("git commit -m 'update docs/x.md'", "git_commit"),
        ('git commit -am "docs/x.md"', "git_commit"),
        ("git commit --message=docs/x.md", "git_commit"),
        ("git stash push -m 'docs/x.md'", "git_stash"),
        ("git tag -a v1 -m 'docs/x.md'", "git_tag"),
        ("git merge -m 'docs/x.md' feature", "git_merge"),
        ("git notes add -m 'docs/x.md'", "git_notes"),
        ("git revert -m 1 abc123", "git_revert"),
        ("git cherry-pick -m 1 abc123", "git_cherry_pick"),
    ],
)
def test_message_taking_subcommands_do_not_emit_write_file(
    cmd: str, expected_sub_action: str
) -> None:
    res = adapt(_payload(cmd), _cfg())
    assert not any(q.action == "write_file" for q in res.queries), (
        f"Unexpected write_file in {res.queries!r} for {cmd!r}"
    )
    assert any(q.action == expected_sub_action and q.resource == "ANY" for q in res.queries)
    assert Query("run_command", "ANY", "ANY") in res.queries
    _assert_all_parsable(res.queries)


def test_branch_m_tokens_not_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    classified: list[str] = []
    real_classify = adapter_mod.classify_path

    def spy_classify(path: str, cwd: Any, config: Any) -> Any:
        classified.append(path)
        return real_classify(path, cwd, config)

    monkeypatch.setattr(adapter_mod, "classify_path", spy_classify)
    res = adapt(_payload("git branch -m old new"), _cfg())
    # V1c D-A: branch operands are ref names, not paths, so they are no longer scanned at all
    assert classified == [], f"Expected no path scan, got {classified!r}"
    assert any(q.action == "git_branch" for q in res.queries)


def test_branch_m_docs_path_not_dropped() -> None:
    res = adapt(_payload("git branch -m docs/old new"), _cfg())
    # V1c D-A: a branch named docs/old is a ref, not a docs path
    docs_displays = [q.display for q in res.queries if q.action == "write_file"]
    assert docs_displays == [], f"Expected no write queries, got {docs_displays!r}"
    assert not any(q.resource == "DocsDir" for q in res.queries)
    assert any(q.action == "git_branch" and q.resource == "ANY" for q in res.queries)
    assert Query("run_command", "ANY", "ANY") in res.queries
    _assert_all_parsable(res.queries)


def test_decide_bundled_git_checkout_m_docs_denied() -> None:
    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    dec_checkout = decide(
        _payload("git checkout -m docs/x.md"), bundled, now=NOW, home=HOME, package_dir=PKG_DIR
    )
    assert dec_checkout.decision == "deny", (
        f"Expected deny for git checkout -m docs/x.md, got {dec_checkout.decision}"
    )
    assert dec_checkout.reason is not None and "DENY-DOCS-WRITE" in dec_checkout.reason

    dec_commit = decide(
        _payload("git commit -m 'update docs/x.md'"),
        bundled,
        now=NOW,
        home=HOME,
        package_dir=PKG_DIR,
    )
    assert dec_commit.decision == "allow"

    # V1c D-A: staging does not modify docs/
    dec_add = decide(
        _payload("git add docs/x.md"), bundled, now=NOW, home=HOME, package_dir=PKG_DIR
    )
    assert dec_add.decision == "allow"
