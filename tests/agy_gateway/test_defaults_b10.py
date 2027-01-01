"""Item 10: the Antigravity defaults drop the no-op `UNLESS APPROVED BY Supervisor`, and the README gets a rules
table per host, a scope table for `rge cc install`, the heuristic-classifier statement and a SECURITY.md.

The hooks never pass an approval (approval_state is empty), so `UNLESS APPROVED BY` always matched: removing it must
not change any decision, and a project file written by an older `rge init` (with the clause) must still count as
having the git rules.
"""

from __future__ import annotations

import io
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.coverage import missing_defaults
from rge.agsl.parser import parse_policy
from rge.agy.hook import decide, policy_support
from rge.agy.install import DEFAULT_POLICY_TEMPLATE, install
from tests.docs_rules import DOCS_RULES

REPO = Path(__file__).resolve().parents[2]
BUNDLED = REPO / "src" / "rge" / "agy" / "policies" / "agy.agsl"
OLD_DEFAULT = Path(__file__).resolve().parent / "fixtures" / "b7_history" / "default_rules_7b0830e.agsl"
README = REPO / "README.md"
SECURITY = REPO / "SECURITY.md"
WS = "c:/files/coding/agy-b10"
HOME = "c:/users/tester"
PKG = str(REPO / "src" / "rge")
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)


def _old_text() -> str:
    return OLD_DEFAULT.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _decide(command: str, policy: str) -> Any:
    payload = {"workspacePaths": [WS], "artifactDirectoryPath": f"{HOME}/.gemini/antigravity/brain/b10",
               "toolCall": {"name": "run_command", "args": {"CommandLine": command}}}
    return decide(payload, policy, NOW, home=HOME, package_dir=PKG)


# --- the rule files --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("source", ["bundled", "template"])
def test_no_default_rule_has_an_approval_clause(source: str) -> None:
    text = BUNDLED.read_text(encoding="utf-8") if source == "bundled" else DEFAULT_POLICY_TEMPLATE
    assert "APPROVED BY" not in text.replace("COUNT and WHEN APPROVED BY are not supported", "")
    assert all(r.modifier is None for r in parse_policy(text))
    report = policy_support(text)
    assert report.ok and report.warnings == ()


def test_only_the_two_clauses_were_removed() -> None:
    # Item 10's own file; item 20 added rules later.
    item10 = (OLD_DEFAULT.parent / "default_rules_item10.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    assert item10 == _old_text().replace(" UNLESS APPROVED BY Supervisor", "")


def test_item_33_only_added_the_delete_rule_and_a_comment() -> None:
    item20 = (OLD_DEFAULT.parent / "default_rules_item20.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    added = [ln for ln in DOCS_RULES.splitlines() if ln not in item20.splitlines()]
    assert len(added) == 2 and added[1].startswith("RULE ESC-RECURSIVE-DEL ")
    assert [ln for ln in DOCS_RULES.splitlines() if ln not in added] == item20.splitlines()


def test_item_34_only_changed_the_docs_rules() -> None:
    def rules(text: str) -> set[str]:
        return {ln.split(" ")[1] for ln in text.splitlines() if ln.startswith("RULE ")}
    assert rules(DOCS_RULES) - rules(DEFAULT_POLICY_TEMPLATE) == {"DENY-DOCS-WRITE", "DENY-DOCS-DEL", "ESC-SCRIPT-DOCS"}
    assert rules(DEFAULT_POLICY_TEMPLATE) - rules(DOCS_RULES) == {"ESC-README-WRITE", "ESC-README-DEL", "ALLOW-SCRIPT-DOCS"}


def test_item_20_only_added_two_rules_and_a_comment() -> None:
    item20 = (OLD_DEFAULT.parent / "default_rules_item20.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    item10 = (OLD_DEFAULT.parent / "default_rules_item10.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    added = [ln for ln in item20.splitlines() if ln not in item10.splitlines()]
    assert [ln.split(" ")[1] for ln in added if ln.startswith("RULE ")] == ["ESC-GIT-STASH", "ESC-GIT-RESET"]
    assert len(added) == 3
    assert [ln for ln in item20.splitlines() if ln not in added] == item10.splitlines()


@pytest.mark.parametrize("command", [
    "git push",
    "git push origin main --force",
    "git -C sub push",
    "cd sub && git push",
    "git clean -fdx",
    "git clean -f",
    "git status",
    "Remove-Item docs\\a.md",
    "echo x > .agents\\rge.agsl",
])
def test_decisions_unchanged_against_the_old_default_file(command: str) -> None:
    old, new = _decide(command, _old_text()), _decide(command, DOCS_RULES)
    assert (old.decision, old.reason, old.rule_id) == (new.decision, new.reason, new.rule_id)


def test_git_rules_still_ask() -> None:
    for command, rule in (("git push", "ESC-GIT-PUSH"), ("git clean -fdx", "ESC-GIT-CLEAN")):
        d = _decide(command, DEFAULT_POLICY_TEMPLATE)
        assert d.decision == "force_ask" and rule in (d.rule_id or ""), d


def test_an_old_project_file_with_the_clause_covers_every_default_but_the_later_ones() -> None:
    missing = missing_defaults(parse_policy(_old_text()), parse_policy(DEFAULT_POLICY_TEMPLATE), ("AntigravityAgent",))
    assert [r.id for r in missing] == ["ESC-RECURSIVE-DEL", "ESC-GIT-STASH", "ESC-GIT-RESET"]


def test_rge_init_force_on_an_old_file_suggests_only_the_later_lines(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    (project / ".agents").mkdir(parents=True)
    (project / ".agents" / "rge.agsl").write_bytes(_old_text().encode("utf-8"))
    out, err = io.StringIO(), io.StringIO()
    assert install(project, force=True, stdout=out, stderr=err) == 0, err.getvalue()
    assert err.getvalue() == ""
    assert "kept existing policy" in out.getvalue()
    suggested = [ln.strip() for ln in out.getvalue().splitlines() if ln.strip().startswith("RULE ")]
    assert suggested == ["RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;",
                         "RULE ESC-GIT-STASH : EVERYONE can git_stash_push ON ANY -> escalate ;",
                         "RULE ESC-GIT-RESET : EVERYONE can git_reset_hard ON ANY -> escalate ;"]
    assert (project / ".agents" / "rge.agsl").read_bytes().decode("utf-8") == _old_text()  # kept, as before


def test_rge_init_force_on_the_oldest_file_suggests_the_clean_rule_without_the_clause(tmp_path: Path) -> None:
    oldest = (OLD_DEFAULT.parent / "default_rules_8741db5.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    assert "ESC-GIT-CLEAN" not in oldest
    project = tmp_path / "proj"
    (project / ".agents").mkdir(parents=True)
    (project / ".agents" / "rge.agsl").write_bytes(oldest.encode("utf-8"))
    out, err = io.StringIO(), io.StringIO()
    assert install(project, force=True, stdout=out, stderr=err) == 0, err.getvalue()
    lines = [ln.strip() for ln in out.getvalue().splitlines()]
    assert "RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate ;" in lines
    assert "UNLESS APPROVED BY" not in out.getvalue()


# --- README and SECURITY.md --------------------------------------------------------------------------------------------

def _readme() -> str:
    return README.read_text(encoding="utf-8")


def _guide() -> str:
    return (REPO / "docs" / "GUIDE.md").read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    start = text.index(f"\n## {heading}\n")
    end = text.find("\n## ", start + 1)
    return text[start: end if end != -1 else len(text)]


def _table_rows(section: str) -> list[list[str]]:
    rows = []
    for line in section.splitlines():
        if line.startswith("|") and not re.match(r"^\|[-| :]+\|$", line):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


@pytest.mark.parametrize("text", [_readme, _guide])
def test_rules_table_has_a_column_per_host(text: Any) -> None:
    rows = _table_rows(_section(text(), "What the default rules do"))
    assert rows[0] == ["The agent tries to", "Antigravity", "Claude Code"]
    assert all(len(r) == 3 for r in rows), [r for r in rows if len(r) != 3]


@pytest.mark.parametrize("text", [_readme, _guide])
def test_rules_table_shows_the_readme_rule_and_no_docs_rule(text: Any) -> None:
    rows = _table_rows(_section(text(), "What the default rules do"))
    assert not [r for r in rows if "`docs/`" in r[0]]
    docs = [r for r in rows if "`README.md`" in r[0] and "shell" not in r[0]]
    assert docs, "no README.md row"
    for row in docs:
        assert row[1].startswith("asks"), row
        assert row[2].startswith("allowed"), row


def test_rules_table_marks_host_specific_rules() -> None:
    rows = {r[0]: r[1:] for r in _table_rows(_section(_guide(), "What the default rules do"))}
    recursive = [v for k, v in rows.items() if "recursive delete" in k.lower()]
    assert recursive and recursive[0][0].startswith("asks") and recursive[0][1].startswith("asks"), recursive  # item 33
    typing = [v for k, v in rows.items() if "running terminal" in k.lower()]
    assert typing and typing[0][0].startswith("asks") and typing[0][1].startswith("not applicable"), typing


def test_scope_table_lists_the_three_claude_code_scopes() -> None:
    rows = _table_rows(_section(_guide(), "Use it with Claude Code"))
    scopes = {r[0]: r for r in rows if r[0].startswith("`")}
    assert set(scopes) >= {"`local` (default)", "`project`", "`user`"}, scopes
    assert "settings.local.json" in scopes["`local` (default)"][1]
    assert "<project>\\.claude\\settings.json" in scopes["`project`"][1]
    assert "~\\.claude\\settings.json" in scopes["`user`"][1]


def test_the_readme_stays_short_and_its_links_work() -> None:
    text = _readme()
    assert len(text.split()) < 1500  # details belong in docs/GUIDE.md and docs/LIMITS.md
    links = re.findall(r"rge-guard/blob/main/([\w./-]+)(?:#([\w-]+))?", text)
    assert {f for f, _ in links} >= {"SECURITY.md", "docs/GUIDE.md", "docs/LIMITS.md", "docs/AGSL_REFERENCE.md"}
    for f, anchor in links:
        heads = [h.lower().replace(" ", "-") for h in re.findall(r"^#+ (.+)$", (REPO / f).read_text(encoding="utf-8"), re.M)]
        assert not anchor or anchor in heads, (f, anchor)
    assert not re.search(r"\]\((?!https://|#)", text)  # a relative link breaks on the PyPI page


def test_heuristic_statement_is_near_the_top() -> None:
    text = _readme()
    head = text[: text.index("\n## What the default rules do\n")]
    assert "heuristic" in head
    assert "SECURITY.md" in head


def test_security_policy_exists_and_has_a_reporting_channel() -> None:
    text = SECURITY.read_text(encoding="utf-8")
    assert text.startswith("# Security policy")
    for heading in ("## Reporting a bypass", "## What counts", "## Supported versions"):
        assert f"\n{heading}\n" in text, heading
    assert "Report a vulnerability" in text


def test_no_relative_links_to_repository_files() -> None:
    # a relative link breaks on the PyPI page (item 9)
    assert not re.search(r"\]\((?!https?://|#)[^)]+\)", _readme())
