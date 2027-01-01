"""B3 path-normalisation pass (pre-existing leads from the T1 review, dev/T1_EVIDENCE.txt line 167).

1. Drive-relative paths (`C:foo`): Windows resolves them against the current folder of that drive. For the drive
   of the cwd that folder is the cwd, so `C:.agents\\rge.agsl` with cwd `C:\\w` is `C:\\w\\.agents\\rge.agsl`.
   They used to be read as drive-root paths (`C:\\.agents\\...`), which let a protected write through.
2. A relative payload cwd is joined to the workspace root; if its `..` segments climb above the root, the base
   is unknown and relative paths are unresolvable, which classifies as protected (review G8: clamping to the
   root guessed wrong when the host resolves the cwd against the root; never seen in 15,394 recorded calls).
3. `.agents` itself a junction: writes through the link and to its target stay protected.
"""

from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from rge.agy.paths import PathConfig, ResourceClass, classify_path, normalize_path
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED = DOCS_RULES
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    (w / "docs").mkdir(parents=True)
    (w / "scratch").mkdir()
    return w


def _drive(p: Path) -> str:
    return str(p)[:2]  # e.g. "C:"


def _cfg(ws: Path) -> PathConfig:
    return PathConfig(workspace_roots=(str(ws),))


def _decide(ws: Path, tool: str, cwd: str | None = None, **args: Any) -> Any:
    if cwd is not None:
        args["Cwd"] = cwd
    payload = {
        "workspacePaths": [str(ws)],
        "artifactDirectoryPath": str(ws.parent / "home" / ".gemini" / "antigravity" / "brain" / "c1"),
        "toolCall": {"name": tool, "args": args},
    }
    return decide(payload, BUNDLED, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


# --- 1. drive-relative paths --------------------------------------------------------------------------------------


def test_drive_relative_resolves_against_cwd_on_the_same_drive(ws: Path) -> None:
    d = _drive(ws)
    assert normalize_path(f"{d}.agents/rge.agsl", str(ws), str(ws)) == normalize_path(
        str(ws / ".agents" / "rge.agsl"), None, str(ws)
    )
    assert normalize_path(f"{d}docs\\a.md", str(ws / "scratch"), str(ws)) == normalize_path(
        str(ws / "scratch" / "docs" / "a.md"), None, str(ws)
    )


def test_bare_drive_is_the_cwd(ws: Path) -> None:
    d = _drive(ws)
    assert normalize_path(d, str(ws), str(ws)) == normalize_path(str(ws), None, str(ws))


@pytest.mark.parametrize("rel, cls", [(".agents/rge.agsl", ResourceClass.HOOK_CONFIG), ("docs/a.md", ResourceClass.DOCS_DIR)])
def test_drive_relative_is_classified_inside_the_workspace(ws: Path, rel: str, cls: ResourceClass) -> None:
    assert classify_path(f"{_drive(ws)}{rel}", str(ws), _cfg(ws)) == cls


def test_drive_relative_write_tool_is_denied(ws: Path) -> None:
    d = _decide(ws, "write_to_file", cwd=str(ws), TargetFile=f"{_drive(ws)}docs\\a.md")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


def test_drive_relative_shell_write_is_denied(ws: Path) -> None:
    d = _decide(ws, "run_command", cwd=str(ws), CommandLine=f"Set-Content {_drive(ws)}.agents\\rge.agsl x")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_drive_relative_on_another_drive_is_unchanged(ws: Path) -> None:
    other = "Q:" if _drive(ws).upper() != "Q:" else "R:"
    # The current folder of another drive is unknown; the drive root is kept (documented limit).
    assert normalize_path(f"{other}foo/bar", str(ws), str(ws)) == f"{other.lower()}/foo/bar"


def test_absolute_and_stream_paths_unchanged(ws: Path) -> None:
    assert normalize_path(str(ws / "docs" / "a.md"), None, str(ws)).endswith("/docs/a.md")
    assert classify_path(str(ws / "docs" / "a.md:s"), None, _cfg(ws)) == ResourceClass.DOCS_DIR


# --- 2. relative payload cwd --------------------------------------------------------------------------------------


@pytest.mark.parametrize("cwd", ["../..", "..\\..\\", "scratch/../../..", ".."])
def test_relative_cwd_above_the_workspace_is_unresolvable(ws: Path, cwd: str) -> None:
    assert classify_path(".agents/hooks.json", cwd, _cfg(ws)) == ResourceClass.UNRESOLVABLE
    assert classify_path("docs/a.md", cwd, _cfg(ws)) == ResourceClass.UNRESOLVABLE
    assert classify_path("ws/docs/a.md", cwd, _cfg(ws)) == ResourceClass.UNRESOLVABLE  # G8
    assert classify_path(str(ws / "docs" / "a.md"), cwd, _cfg(ws)) == ResourceClass.DOCS_DIR  # absolute: known


def test_relative_cwd_inside_the_workspace_is_kept(ws: Path) -> None:
    assert normalize_path("a.md", "scratch", str(ws)) == normalize_path(str(ws / "scratch" / "a.md"), None, str(ws))
    assert normalize_path("a.md", "scratch/..", str(ws)) == normalize_path(str(ws / "a.md"), None, str(ws))
    assert classify_path("../docs/a.md", "scratch", _cfg(ws)) == ResourceClass.DOCS_DIR


def test_relative_cwd_write_is_denied(ws: Path) -> None:
    for cmd in ("Set-Content docs\\a.md x", "Set-Content ws\\docs\\a.md x", "Set-Content scratch\\a.txt x"):
        d = _decide(ws, "run_command", cwd="../..", CommandLine=cmd)
        assert d.decision == "deny", (cmd, d)


# --- 3. .agents itself a junction ---------------------------------------------------------------------------------


def _junction(link: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"mklink /J failed: {r.stdout} {r.stderr}")


@pytest.mark.parametrize("target_rel", ["scratch/real_agents", "../outside_agents"])
def test_agents_junction_target_stays_protected(ws: Path, target_rel: str) -> None:
    target = (ws / target_rel).resolve()
    _junction(ws / ".agents", target)
    cfg = _cfg(ws)
    assert classify_path(str(ws / ".agents" / "rge.agsl"), None, cfg) == ResourceClass.HOOK_CONFIG
    assert classify_path(str(target / "rge.agsl"), None, cfg) == ResourceClass.HOOK_CONFIG
    d = _decide(ws, "write_to_file", TargetFile=str(target / "hooks.json"))
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


# --- hostile review round (dev/B_EVIDENCE.txt): Hydrogen H10-H14 ---------------------------------------------------


@pytest.mark.parametrize("cwd_fmt, target", [
    ("{D}", r"docs\a.md"),  # H10: drive-relative cwd on the workspace drive
    ("{D}scratch", r"..\docs\a.md"),
    (" {WS}", r"docs\a.md"),  # H11: leading space in the payload cwd
    (".../..", r"docs\a.md"),  # H12: `...` collapses to nothing, then `..` climbs out -> unresolvable
])
def test_review_cwd_forms(ws: Path, cwd_fmt: str, target: str) -> None:
    cwd = cwd_fmt.replace("{D}", _drive(ws)).replace("{WS}", str(ws))
    d = _decide(ws, "write_to_file", cwd=cwd, TargetFile=target)
    assert d.decision == "deny" and d.rule_id in ("DENY-DOCS-WRITE", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("cwd, cmd", [
    ("scratch/sub", r"Set-Content $PWD\..\..\docs\a.md x"),  # H13: $PWD is the resolved cwd
    ("../..", r"Set-Content $PWD\docs\a.md x"),
])
def test_review_pwd_with_relative_cwd(ws: Path, cwd: str, cmd: str) -> None:
    d = _decide(ws, "run_command", cwd=cwd, CommandLine=cmd)
    assert d.decision == "deny" and d.rule_id in ("DENY-DOCS-WRITE", "DENY-PROTECTED-WRITE"), d


def test_review_drive_relative_after_drive_change(ws: Path) -> None:  # H14
    other = "Q:" if _drive(ws).upper() != "Q:" else "R:"
    cmd = 'cmd /c "cd /d ' + other + r'\other & echo x > ' + _drive(ws) + r'docs\a.md"'
    d = _decide(ws, "run_command", cwd=str(ws), CommandLine=cmd)
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d
