"""B1: a copy or move whose destination is the workspace root itself.

A bare root destination used to become `write_file ANY` (deny). Krishna's rule (2026-11-28): the written path is
root + the source's own name; it stays unknown (deny) only when that name cannot be read from the command.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED = DOCS_RULES
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    (w / "docs").mkdir(parents=True)
    (w / "scratch" / "docs").mkdir(parents=True)
    (w / "scratch" / "a.txt").write_text("x", encoding="utf-8")
    return w


def _decide(ws: Path, cmd: str, cwd: str | None = None) -> Any:
    args: dict[str, Any] = {"CommandLine": cmd, "Cwd": cwd if cwd is not None else str(ws)}
    payload = {
        "workspacePaths": [str(ws)],
        "artifactDirectoryPath": str(ws.parent / "home" / ".gemini" / "antigravity" / "brain" / "c1"),
        "toolCall": {"name": "run_command", "args": args},
    }
    return decide(payload, BUNDLED, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


@pytest.mark.parametrize("cmd", [
    r"Copy-Item scratch\a.txt .",
    r"Copy-Item scratch\a.txt .\ ",
    r"Copy-Item -Path scratch\a.txt -Destination .",
    r"Move-Item scratch\a.txt .",
    "cp scratch/a.txt .",
    r'Copy-Item "scratch\a.txt" "."',
    r"Copy-Item scratch\a.txt, scratch\b.txt .",
])
def test_root_destination_uses_the_source_name(ws: Path, cmd: str) -> None:
    d = _decide(ws, cmd)
    assert d.decision == "allow", d


def test_absolute_root_destination(ws: Path) -> None:
    assert _decide(ws, f'Copy-Item scratch\\a.txt "{ws}"').decision == "allow"


def test_root_destination_from_a_subfolder(ws: Path) -> None:
    assert _decide(ws, r"Copy-Item a.txt ..", cwd=str(ws / "scratch")).decision == "allow"


@pytest.mark.parametrize("cmd, rule", [
    (r"Copy-Item -Recurse scratch\docs .", "DENY-DOCS-WRITE"),  # lands on <ws>/docs
    (r"Copy-Item scratch\.agents .", "DENY-PROTECTED-WRITE"),  # lands on <ws>/.agents
    (r"Copy-Item scratch\* .", "DENY-DOCS-WRITE"),  # wildcard: names unknown -> unchanged (ANY)
    (r"Copy-Item $src .", "DENY-DOCS-WRITE"),  # variable: name unknown -> unchanged (ANY)
])
def test_root_destination_still_blocks(ws: Path, cmd: str, rule: str) -> None:
    d = _decide(ws, cmd)
    assert (d.decision, d.rule_id) == ("deny", rule), d


def test_copy_into_docs_folder_unchanged(ws: Path) -> None:
    d = _decide(ws, r"Copy-Item scratch\a.txt docs")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


def test_root_destination_written_file_counts_for_v1d(ws: Path) -> None:
    # the copied file is "written earlier in this command" when it is then run
    (ws / "scratch" / "x.py").write_text("print(1)\n", encoding="utf-8")
    (ws / "x.py").write_text("print(1)\n", encoding="utf-8")
    d = _decide(ws, r"Copy-Item scratch\x.py .; python x.py")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-UNINSPECTED"), d


# --- hostile review round (dev/B_EVIDENCE.txt): Hydrogen H1-H9, H16-H17 -------------------------------------------


@pytest.mark.parametrize("cmd, rule, cls", [
    (r"Copy-Item -Path scratch\a.txt, scratch\docs .", "DENY-DOCS-WRITE", "DocsDir"),  # H1: -Path list + positional
    (r'Copy-Item -Recurse scratch\"docs" .', "DENY-DOCS-WRITE", "ANY"),  # H2: inner quotes -> name not literal
    ("bash -c 'cp -r scratch/\".agents\" .'", "DENY-DOCS-WRITE", "ANY"),
    (r"Copy-Item -Recurse scratch\docs {D}", "DENY-DOCS-WRITE", "DocsDir"),  # H3: bare drive dest = root
    (r"Copy-Item -Recurse {D}docs .", "DENY-DOCS-WRITE", "DocsDir"),  # H4: drive-relative source name
    (r"copy scratch\sub .", "DENY-DOCS-WRITE", "ANY"),
    (r"Copy-Item @params .", "DENY-DOCS-WRITE", "ANY"),  # H6: splat
    (r"Move-Item scratch\a.txt,.agents\rge.agsl .", "DENY-PROTECTED-DEL", "Protected"),  # H9: list, no space
    (r"Move-Item scratch\a.txt,.agents\rge.agsl scratch\sub2", "DENY-PROTECTED-DEL", "Protected"),  # pre-existing
    (r"Copy-Item -Recurse scratch\docs .", "DENY-DOCS-WRITE", "DocsDir"),  # H16: proves B1 ran (not ANY)
])
def test_review_root_destination_blocks(ws: Path, cmd: str, rule: str, cls: str) -> None:
    (ws / "scratch" / "sub2").mkdir(exist_ok=True)
    d = _decide(ws, cmd.replace("{D}", str(ws)[:2]))
    assert d.decision == "deny" and d.resource_class == cls, d
    if rule == "DENY-PROTECTED-DEL":  # a move both writes and deletes; either protected rule may be reported
        assert d.rule_id in ("DENY-PROTECTED-DEL", "DENY-PROTECTED-WRITE"), d
    else:
        assert d.rule_id == rule, d


def test_cp_parents_keeps_the_folders(ws: Path) -> None:  # H7
    d = _decide(ws, 'bash -c "cp --parents docs/a.txt .."', cwd=str(ws / "scratch"))
    assert d.decision == "deny", d


@pytest.mark.parametrize("cmd, sub", [
    (r'Copy-Item "scratch\foo,docs" .', False),  # H8: a quoted name with a comma is one name
    (r"Copy-Item scratch\a.txt,scratch\b.txt .", False),  # H17: list without a space
    ("cp a.txt ..", True),  # from scratch, `..` is the root
])
def test_review_root_destination_allows(ws: Path, cmd: str, sub: bool) -> None:
    d = _decide(ws, cmd, cwd=str(ws / "scratch") if sub else None)
    assert d.decision == "allow", d


# --- hostile review round: GPT-6 Astra G1, G3, G9, G10 -----------------------------------------------------------


@pytest.mark.parametrize("cmd, cwd_sub", [
    ('bash -c "cp -rT scratch ."', False),  # G1: -T copies the folder's contents
    ("cp --no-target-directory -r scratch .", False),
    ('Copy-Item "$(' + "Remove" + r'-Item -LiteralPath x.txt)scratch\a.txt" .', False),  # G3: subexpression in source
    ("Copy-Item -Recurse docs ..", True),  # G9: destination base is `..`, not the cwd
    (r"Copy-Item -Recurse scratch\a.txt,scratch\docs .", False),  # G10: second source not dropped
])
def test_gpt_review_root_destination_blocks(ws: Path, cmd: str, cwd_sub: bool) -> None:
    if cwd_sub:
        (ws / "scratch" / "docs").mkdir(exist_ok=True)
    d = _decide(ws, cmd, cwd=str(ws / "scratch") if cwd_sub else None)
    assert d.decision == "deny", d


def test_powershell_passthru_is_not_a_gnu_flag(ws: Path) -> None:
    assert _decide(ws, r"Copy-Item scratch\a.txt . -PassThru").decision == "allow"
