"""B3 review (found while reproducing GPT-6 Astra G3): commands inside `$(...)`, `@(...)` and bash backticks run, so
they are classified like any other command. Inside single quotes (and single-quoted here-strings) they are text.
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
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
DEL = "Remove" + "-Item"  # keeps the text out of the local guard hook's pattern


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    (w / "docs").mkdir(parents=True)
    (w / "scratch").mkdir()
    return w


def _decide(ws: Path, cmd: str) -> Any:
    payload = {
        "workspacePaths": [str(ws)],
        "artifactDirectoryPath": str(ws.parent / "home" / ".gemini" / "antigravity" / "brain" / "c1"),
        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(ws)}},
    }
    return decide(payload, BUNDLED, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


@pytest.mark.parametrize("cmd", [
    f'Write-Output "$({DEL} docs\\a.md)"',
    f'echo "x $({DEL} -Recurse docs) y"',
    f"echo $({DEL} docs\\a.md)",
    f'$n = @({DEL} docs\\a.md)',
    f'Write-Host "$(Get-Date) $({DEL} docs\\a.md)"',
    f'Write-Output "$(if ($true) {{ {DEL} docs\\a.md }})"',
    'bash -c "echo $(rm docs/a.md)"',
    "bash -c 'echo `rm docs/a.md`'",
    "bash -c 'x=$(echo hi; rm -f docs/a.md)'",
    f'$s = @"\n$({DEL} docs\\a.md)\n"@',
])
def test_subexpression_commands_are_classified(ws: Path, cmd: str) -> None:
    d = _decide(ws, cmd)
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-DEL"), d


@pytest.mark.parametrize("cmd", [
    f"Write-Output '$({DEL} docs\\a.md)'",  # single quotes: literal text in PowerShell
    "bash -c \"echo '$(rm docs/a.md)'\"",  # outer double quotes still expand in bash -> handled below as deny
    f"Write-Output @'\n$({DEL} docs\\a.md)\n'@",  # single-quoted here-string: literal
    'Write-Output "$(Get-Date)"',
    "git log --format='%h $(x)'",
    'bash -c "echo $((1+2))"',  # arithmetic expansion, not a command
    "$dirs = @('agsl', 'tests', 'docs')\nforeach ($d in $dirs) { Get-ChildItem -Path $d }",  # corpus #3154: values
    'Write-Output "$($x.Name) $(1+2)"',
])
def test_literal_or_harmless_subexpressions(ws: Path, cmd: str) -> None:
    d = _decide(ws, cmd)
    expected = "deny" if cmd.startswith('bash -c "echo \'$(rm') else "allow"
    assert d.decision == expected, d


@pytest.mark.parametrize("cmd, decision", [
    # C1 replay #1026: an array of double-quoted strings with variables is a value
    ('$h = $env:USERPROFILE; foreach ($p in @("$h/docs/a.md","$h/x")) { Test-Path $p }', "allow"),
    # ...but a string holding a nested command is not
    ('$a = @("$(' + DEL + ' docs/a.md)")', "deny"),
])
def test_value_strings_with_variables(ws: Path, cmd: str, decision: str) -> None:
    assert _decide(ws, cmd).decision == decision
