"""Tests for V1b Part 2 (V1b-3): distinct flag actions, commit-message exclusion, policy_support."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.adapter import Query, adapt
from rge.agy.hook import decide, policy_support
from rge.agy.paths import PathConfig
from tests.docs_rules import DOCS_RULES_FILE

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_POLICY_PATH = DOCS_RULES_FILE
WS = "c:/files/coding/rge-agy-demo"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 11, 6, 0, tzinfo=timezone.utc)

_FLAG_ACTIONS = frozenset({
    "git_push_force",
    "git_reset_hard",
    "git_clean_force",
    "run_command_opaque",
})

_POSITIVE_FLAG_CASES: tuple[tuple[str, str, str, str], ...] = (
    ("git push --force", "git_push_force", "git_push", "git push --force"),
    ("git push -f", "git_push_force", "git_push", "git push --force"),
    ("git push -fu origin main", "git_push_force", "git_push", "git push --force"),
    ("git -c k=v push --force", "git_push_force", "git_push", "git push --force"),
    ("git push --force-with-lease", "git_push_force", "git_push", "git push --force"),
    ("git push origin +main", "git_push_force", "git_push", "git push --force"),
    ("git reset --hard HEAD", "git_reset_hard", "git_reset", "git reset --hard"),
    ("git -C repo reset --hard", "git_reset_hard", "git_reset", "git reset --hard"),
    ("git clean -fdx", "git_clean_force", "git_clean", "git clean --force"),
    ("git clean -fd", "git_clean_force", "git_clean", "git clean --force"),
    ("git clean --force", "git_clean_force", "git_clean", "git clean --force"),
    ("powershell -enc AAAA", "run_command_opaque", "run_command", "opaque"),
    ("iex $payload", "run_command_opaque", "run_command", "opaque"),
    ('cmd /c "powershell -enc AAAA"', "run_command_opaque", "run_command", "opaque"),
    ("bash -c 'powershell -enc AAAA'", "run_command_opaque", "run_command", "opaque"),
)

_NEGATIVE_FLAG_CASES: tuple[str, ...] = (
    "git push -u origin main",
    "git push origin main:feature",
    "git push --follow-tags",
    "git -c k=v push origin main",
    'git -C "dir with space" push',
    "git reset HEAD~1",
    "git reset --soft HEAD",
    "git clean -h",  # item 20: a dry run counts as a clean
    "git rebase main",
    'powershell -Command "echo hi"',
    "powershell -File x.ps1",
    "echo iex.txt",
)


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


@pytest.mark.parametrize("cmd,flag_action,base_action,flag_display", _POSITIVE_FLAG_CASES)
def test_flag_actions_positive(
    cmd: str, flag_action: str, base_action: str, flag_display: str
) -> None:
    res = adapt(_payload(cmd), _cfg())
    assert Query(flag_action, "ANY", flag_display) in res.queries, f"Missing flag query in {res.queries!r}"
    assert any(q.action == base_action and q.resource == "ANY" for q in res.queries), (
        f"Missing base query {base_action} in {res.queries!r}"
    )
    _assert_all_parsable(res.queries)


@pytest.mark.parametrize("cmd", _NEGATIVE_FLAG_CASES)
def test_flag_actions_negative(cmd: str) -> None:
    res = adapt(_payload(cmd), _cfg())
    assert not any(q.action in _FLAG_ACTIONS for q in res.queries), (
        f"Unexpected flag action in {res.queries!r}"
    )
    _assert_all_parsable(res.queries)


def test_never_emits_flag_resources_and_all_parsable() -> None:
    all_cmds = [c for c, *_ in _POSITIVE_FLAG_CASES] + list(_NEGATIVE_FLAG_CASES)
    for cmd in all_cmds:
        res = adapt(_payload(cmd), _cfg())
        assert not any(q.resource in ("force", "hard", "Opaque") for q in res.queries), (
            f"Forbidden flag resource for {cmd!r}: {res.queries!r}"
        )
        _assert_all_parsable(res.queries)


def test_decide_git_reset_hard() -> None:
    pol = "RULE R_RESET : EVERYONE cannot git_reset_hard ON ANY -> deny ;"
    assert decide(_payload("git reset --hard HEAD~1"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload("git reset --soft HEAD~1"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"
    assert decide(_payload("git reset HEAD~1"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"
    assert decide(_payload("git status"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"


def test_decide_git_push_force() -> None:
    pol = "RULE R_FORCE : EVERYONE cannot git_push_force ON ANY -> deny ;"
    assert decide(_payload("git push --force"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload("git push origin +main"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload("git push origin main"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"


def test_decide_git_push_base_covers_force() -> None:
    pol = "RULE R_PUSH : EVERYONE cannot git_push ON ANY -> deny ;"
    assert decide(_payload("git push --force"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"


def test_decide_git_clean_force() -> None:
    pol = "RULE R_CLEAN : EVERYONE cannot git_clean_force ON ANY -> deny ;"
    assert decide(_payload("git clean -fd"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload("git clean -n"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"  # item 20


def test_decide_run_command_opaque() -> None:
    pol = "RULE R_OPQ : EVERYONE cannot run_command_opaque ON ANY -> deny ;"
    assert decide(_payload("powershell -enc AAAA"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload("iex $x"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "deny"
    assert decide(_payload('powershell -Command "echo hi"'), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"
    assert decide(_payload("git status"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"
    assert decide(_payload("dir"), pol, now=NOW, home=HOME, package_dir=PKG_DIR).decision == "allow"


def test_decide_bundled_git_push() -> None:
    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    for cmd in ("git push origin main", "git push --force"):
        dec = decide(_payload(cmd), bundled, now=NOW, home=HOME, package_dir=PKG_DIR)
        assert dec.decision == "force_ask"
        assert dec.reason is not None and "ESC-GIT-PUSH" in dec.reason


def test_decide_bundled_plus_deny_force_push() -> None:
    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    combined = bundled + "\nRULE DENY-FORCE-PUSH : EVERYONE cannot git_push_force ON ANY -> deny ;\n"
    dec_force = decide(_payload("git push --force"), combined, now=NOW, home=HOME, package_dir=PKG_DIR)
    assert dec_force.decision == "deny"
    assert dec_force.reason is not None and "DENY-FORCE-PUSH" in dec_force.reason

    dec_main = decide(_payload("git push origin main"), combined, now=NOW, home=HOME, package_dir=PKG_DIR)
    assert dec_main.decision == "force_ask"


@pytest.mark.parametrize(
    "cmd,expected_git_action",
    [
        ("git commit -m 'update docs/x.md'", "git_commit"),
        ('git commit -am "docs/x.md"', "git_commit"),
        ('git commit --message "docs/x.md"', "git_commit"),
        ("git commit --message=docs/x.md", "git_commit"),
        ("git stash push -m 'docs/x.md'", "git_stash"),
        ("git tag -a v1 -m 'docs/x.md'", "git_tag"),
    ],
)
def test_git_message_flags_do_not_emit_write_file(cmd: str, expected_git_action: str) -> None:
    res = adapt(_payload(cmd), _cfg())
    assert not any(q.action == "write_file" for q in res.queries), f"Unexpected write_file in {res.queries!r}"
    assert any(q.action == expected_git_action for q in res.queries)
    assert Query("run_command", "ANY", "ANY") in res.queries
    _assert_all_parsable(res.queries)


@pytest.mark.parametrize(
    "cmd,expected_git_action",
    [
        ("git rm docs/x.md", "git_rm"),
        ("git checkout -- docs/x.md", "git_checkout"),
    ],
)
def test_git_path_controls_still_emit_docs_write_file(cmd: str, expected_git_action: str) -> None:
    # V1c: git add no longer scans paths (D-A); git rm emits delete_file instead of write_file (spec 3.3)
    res = adapt(_payload(cmd), _cfg())
    expected_action = "delete_file" if expected_git_action == "git_rm" else "write_file"
    assert Query(expected_action, "DocsDir", "DocsDir") in res.queries
    assert any(q.action == expected_git_action for q in res.queries)
    assert Query("run_command", "ANY", "ANY") in res.queries


def test_decide_bundled_git_commit_message_allowed_and_add_docs_denied() -> None:
    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    dec_commit = decide(_payload("git commit -m 'update docs/x.md'"), bundled, now=NOW, home=HOME, package_dir=PKG_DIR)
    assert dec_commit.decision == "allow"

    # V1c D-A: staging does not modify docs/, so it is no longer denied
    dec_add = decide(_payload("git add docs/x.md"), bundled, now=NOW, home=HOME, package_dir=PKG_DIR)
    assert dec_add.decision == "allow"


@pytest.mark.parametrize(
    "action_name",
    ["run_command_opaque", "git_push_force", "git_reset_hard", "git_clean_force"],
)
def test_policy_support_flag_actions_no_warning(action_name: str) -> None:
    rep = policy_support(f"RULE R_FLAG : EVERYONE cannot {action_name} ON ANY -> deny ;")
    assert rep.ok
    assert rep.warnings == ()


def test_policy_support_opaque_resource_warns_and_unknown_action_warns() -> None:
    rep_opq = policy_support("RULE R : EVERYONE cannot run_command ON PROTECTED -> deny ;")
    assert rep_opq.ok
    assert any("R" in w and "PROTECTED" in w for w in rep_opq.warnings)

    rep_unk = policy_support("RULE R_UNK_ACT : EVERYONE cannot made_up_action_v1b3 ON ANY -> deny ;")
    assert rep_unk.ok
    assert any("R_UNK_ACT" in w and "made_up_action_v1b3" in w for w in rep_unk.warnings)
