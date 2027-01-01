"""Step T1: the Antigravity app's teamwork mode keeps its state in <workspace>/.agents/teamwork/.

That one folder under each workspace root is ordinary workspace; everything else in .agents
(hooks.json, rge.agsl, skills, the folder itself) and every other .agents folder stays Protected.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.adapter import adapt
from rge.agy.hook import decide
from rge.agy.paths import HOOK_CONFIG, WORKSPACE, PathConfig, classify_path

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY = (REPO_ROOT / "src" / "rge" / "agy" / "policies" / "agy.agsl").read_text(encoding="utf-8")
WS = "C:/w"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
CFG = PathConfig(workspace_roots=(WS,), docs_dir_names=("docs",), ide_user_dir=f"{HOME}/.gemini")


def _cmd(cmd: str, ws: str = WS) -> dict[str, Any]:
    return {"workspacePaths": [ws], "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}


def _write(path: str, ws: str = WS) -> dict[str, Any]:
    args = {"TargetFile": path, "CodeContent": "x"}
    return {"workspacePaths": [ws], "toolCall": {"name": "write_to_file", "args": args}}


def _decide(payload: dict[str, Any]) -> Any:
    return decide(payload, POLICY, NOW, home=HOME, package_dir=PKG_DIR)


@pytest.mark.parametrize(
    "raw",
    [
        ".agents/teamwork",
        ".agents/teamwork/",
        ".agents/teamwork/orchestrator/progress.md",
        r".agents\teamwork\worker_live_test_1\recon_isgen.py",
        ".agents//teamwork//worker_preprocess_1",
        "C:/w/.agents/teamwork/worker_report_1/audit_report.py",
        r"c:\W\.Agents\TeamWork\Explorer_Tools_1\notes.md",
        ".agents/teamwork/a/../b/c.json",
    ],
)
def test_teamwork_paths_are_workspace(raw: str) -> None:
    assert classify_path(raw, None, CFG) == WORKSPACE


@pytest.mark.parametrize(
    "raw",
    [
        ".agents",
        ".agents/hooks.json",
        ".agents/rge.agsl",
        ".agents/rge_hook.cmd",
        ".agents/teamwork/../hooks.json",
        ".agents/teamwork/../../.agents/rge.agsl",
        ".agents/teamworkx/a.md",
        ".agents/teamwork.md",
        ".agents/x/teamwork/a.md",
        ".agent/teamwork/a.md",
        "teamwork/../.agents/hooks.json",
        "c:/.agents/teamwork/a.md",
        f"{HOME}/.agents/teamwork/a.md",
    ],
)
def test_rest_of_agents_stays_protected(raw: str) -> None:
    assert classify_path(raw, None, CFG) == HOOK_CONFIG


def test_exemption_applies_to_every_workspace_root() -> None:
    cfg = PathConfig(workspace_roots=(WS, "D:/other"), docs_dir_names=("docs",))
    assert classify_path("D:/other/.agents/teamwork/o/p.md", None, cfg) == WORKSPACE
    assert classify_path("D:/other/.agents/rge.agsl", None, cfg) == HOOK_CONFIG


def test_explicit_hook_dir_inside_teamwork_still_protects() -> None:
    cfg = PathConfig(workspace_roots=(WS,), hook_dirs=(f"{WS}/.agents/teamwork/locked",))
    assert classify_path(".agents/teamwork/locked/a.md", None, cfg) == HOOK_CONFIG
    assert classify_path(".agents/teamwork/open/a.md", None, cfg) == WORKSPACE


def test_explicit_hook_dir_at_teamwork_root_still_protects() -> None:
    cfg = PathConfig(workspace_roots=(WS,), hook_dirs=(f"{WS}/.agents/teamwork",))
    assert classify_path(".agents/teamwork/a.md", None, cfg) == HOOK_CONFIG
    assert classify_path(".agents/teamwork", None, cfg) == HOOK_CONFIG


def test_adapter_queries_for_teamwork_write_carry_no_protected() -> None:
    res = {(q.action, q.resource) for q in adapt(_write(".agents/teamwork/orchestrator/progress.md"), CFG).queries}
    assert ("write_file", "Protected") not in res
    assert ("write_file", ".agents/teamwork/orchestrator/progress.md") in res


@pytest.mark.parametrize(
    "payload",
    [
        _write(".agents/teamwork/orchestrator/progress.md"),
        _write("C:/w/.agents/teamwork/worker_preprocess_1/cleaned_prose.json"),
        _cmd(r"New-Item -ItemType Directory -Force .agents\teamwork\worker_1"),
        _cmd(r"Set-Content -Path .agents\teamwork\worker_1\a.json -Value x"),
        _cmd(r"Remove-Item .agents\teamwork\worker_1\tmp.py"),
        _cmd("uv run python .agents/teamwork/worker_live_test_1/recon_scribbr.py"),
        _cmd(
            "uv run python -c \"import os; p = r'c:\\w\\.agents\\teamwork\\worker_live_test_1\\live_responses'; "
            "os.makedirs(p, exist_ok=True); print('Directory created:', os.path.exists(p))\""
        ),
    ],
)
def test_teamwork_actions_allowed(payload: dict[str, Any]) -> None:
    d = _decide(payload)
    assert d.decision == "allow", d


@pytest.mark.parametrize(
    "payload",
    [
        _write(".agents/hooks.json"),
        _write(".agents/teamwork/../rge.agsl"),
        _cmd(r"Remove-Item -Recurse -Force .agents"),
        _cmd(r"Set-Content -Path .agents\rge.agsl -Value x"),
        _cmd(r"Copy-Item .agents\teamwork\w\evil.agsl .agents\rge.agsl"),
    ],
)
def test_protected_actions_still_denied(payload: dict[str, Any]) -> None:
    d = _decide(payload)
    assert d.decision == "deny", d


@pytest.mark.parametrize("target", ["", "skills"])
def test_junction_named_teamwork_pointing_into_agents_stays_protected(tmp_path: Path, target: str) -> None:
    _winapi = pytest.importorskip("_winapi")
    if not hasattr(_winapi, "CreateJunction"):
        pytest.skip("no junction support")
    ws = tmp_path / "ws"
    agents = ws / ".agents"
    (agents / "skills").mkdir(parents=True)
    (agents / "hooks.json").write_text("{}", encoding="utf-8")
    _winapi.CreateJunction(str(agents / target) if target else str(agents), str(agents / "teamwork"))
    cfg = PathConfig(workspace_roots=(str(ws),))
    for name in ("hooks.json", "x.md"):
        assert classify_path(str(agents / "teamwork" / name), None, cfg) == HOOK_CONFIG
    assert _decide(_write(str(agents / "teamwork" / "hooks.json"), ws=str(ws))).decision == "deny"


def test_moving_teamwork_into_skills_asks() -> None:
    # batch 4 item 4: .agents/skills holds instruction files, which ask (it was a deny before 2026-12-14); a skill
    # staged in the exempt teamwork folder still cannot be moved into place without the human's answer
    d = _decide(_cmd(r"Move-Item .agents\teamwork .agents\skills"))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d
