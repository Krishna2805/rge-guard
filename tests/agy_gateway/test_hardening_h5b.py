"""Tests for step H5b: wrapper backstop on any non-zero exit, trimmed payload cwd, adapter error always denies."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import rge.agy.adapter as adapter_mod
from rge.agy.hook import decide
from rge.agy.install import install
from tests.docs_rules import DOCS_RULES_FILE

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_POLICY_PATH = DOCS_RULES_FILE
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
SPIKE_WS = "c:/Files/Coding/agy-spike"
DENY_LINE = {"decision": "deny", "reason": "RGE could not run - blocked. If the Python that RGE uses was moved or removed, install RGE again and run py -m rge init --force in this project."}


def _payload(tool_name: str, args: dict[str, Any], workspace: str, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [workspace],
        "toolCall": {"name": tool_name, "args": args},
    }
    base.update(extra)
    return base


def _fake_package(root: Path, body: str) -> Path:
    pkg = root / "fakepkg" / "rge"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cli.py").write_text(body, encoding="utf-8")
    return pkg.parent


def _run(agents_dir: Path, payload: dict[str, Any]) -> tuple[int, list[str]]:
    proc = subprocess.run(
        ["cmd", "/c", str(agents_dir / "rge_hook.cmd")],
        cwd=str(agents_dir),
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
    )
    lines = [ln for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    return proc.returncode, lines


# ==============================================================================
# Item 1: the wrapper backstop fires on any non-zero exit, including negative NT status codes
# ==============================================================================


@pytest.mark.parametrize(
    "crash_body",
    [
        "import os\ndef main(argv=None):\n    os._exit(-1073741819)\n",  # 0xC0000005, as an access violation gives
        "import os\ndef main(argv=None):\n    os._exit(-1)\n",
        "import os\ndef main(argv=None):\n    os._exit(3)\n",
    ],
    ids=["access_violation", "minus_one", "plus_three"],
)
def test_wrapper_denies_when_python_crashes(tmp_path: Path, crash_body: str) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only: the wrapper is a .cmd file")
    pkg_parent = _fake_package(tmp_path, crash_body)
    ws = tmp_path / "workspace"
    ws.mkdir()
    assert install(project_dir=ws, package_parent=str(pkg_parent)) == 0
    rc, lines = _run(ws / ".agents", _payload("read_file", {"Path": "a.txt"}, str(ws)))
    assert lines == [json.dumps(DENY_LINE, separators=(",", ":"))], f"rc={rc} lines={lines!r}"
    assert rc == 0, f"wrapper exit code {rc}"


def test_wrapper_real_package_single_line_exit_zero(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only: the wrapper is a .cmd file")
    ws = tmp_path / "workspace"
    (ws / "docs").mkdir(parents=True)
    assert install(project_dir=ws) == 0
    rc, lines = _run(ws / ".agents", _payload("write_file", {"Path": str(ws / ".agents" / "a.md"), "Content": "x"}, str(ws)))
    assert rc == 0
    assert len(lines) == 1 and json.loads(lines[0])["decision"] == "deny"
    rc2, lines2 = _run(ws / ".agents", _payload("write_file", {"Path": str(ws / "a.md"), "Content": "x"}, str(ws)))
    assert rc2 == 0
    assert lines2 == ['{"decision": "allow"}'] or [json.loads(x) for x in lines2] == [{"decision": "allow"}]


# ==============================================================================
# Item 1b: hooks.json names the wrapper by absolute, quoted path (the headless CLI 1.5.16 does
# not run hooks with cwd = .agents, so a bare "rge_hook.cmd" was not found and every call failed)
# ==============================================================================


def _hook_command(ws: Path) -> str:
    data = json.loads((ws / ".agents" / "hooks.json").read_text(encoding="utf-8"))
    return data["rge"]["PreToolUse"][0]["hooks"][0]["command"]


def test_hooks_json_command_is_absolute_quoted_wrapper_path(tmp_path: Path) -> None:
    ws = tmp_path / "proj with space"
    ws.mkdir()
    assert install(project_dir=ws) == 0
    expected = '("' + str((ws / ".agents" / "rge_hook.cmd").resolve()) + '") || echo '
    assert _hook_command(ws).startswith(expected)  # item 18: a fallback deny follows


@pytest.mark.parametrize("run_from", ["workspace_root", "elsewhere"])
def test_hook_command_runs_from_any_cwd(tmp_path: Path, run_from: str) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only: the wrapper is a .cmd file")
    ws = tmp_path / "proj with space"
    (ws / "docs").mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    assert install(project_dir=ws) == 0
    cwd = ws if run_from == "workspace_root" else other
    payload = _payload("write_file", {"Path": str(ws / ".agents" / "a.md"), "Content": "x"}, str(ws))
    # The host runs the configured command through "cmd /c <command>"; pass it as one string.
    proc = subprocess.run(
        "cmd /c " + _hook_command(ws),
        cwd=str(cwd),
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
    )
    lines = [ln for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    assert proc.returncode == 0, proc.stderr
    assert len(lines) == 1, f"{lines!r} stderr={proc.stderr!r}"
    out = json.loads(lines[0])
    assert out["decision"] == "deny" and "DENY-PROTECTED-WRITE" in out.get("reason", "")


def test_force_reinstall_rewrites_hook_command(tmp_path: Path) -> None:
    ws = tmp_path / "proj"
    agents = ws / ".agents"
    agents.mkdir(parents=True)
    old = {
        "other": {"PreToolUse": []},
        "rge": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "rge_hook.cmd", "timeout": 30}]}]},
    }
    (agents / "hooks.json").write_text(json.dumps(old), encoding="utf-8")
    assert install(project_dir=ws, force=True) == 0
    data = json.loads((agents / "hooks.json").read_text(encoding="utf-8"))
    assert data["other"] == {"PreToolUse": []}
    assert data["rge"]["PreToolUse"][0]["hooks"][0]["command"].startswith('("' + str((agents / "rge_hook.cmd").resolve()) + '") || echo ')


# ==============================================================================
# Item 2: a payload cwd with surrounding whitespace is trimmed before use
# ==============================================================================


@pytest.mark.parametrize("padded", ["  c:/Files/Coding/agy-spike/docs  ", "\tc:/Files/Coding/agy-spike/docs\n"])
def test_padded_payload_cwd_is_trimmed(padded: str) -> None:
    payload = _payload("run_command", {"CommandLine": "echo hi > a.md"}, SPIKE_WS, cwd=padded)
    dec = decide(payload, BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), NOW, home=HOME, package_dir=PKG_DIR)
    assert dec.decision == "deny", repr(dec)
    assert dec.reason is not None and "DENY-DOCS-WRITE" in dec.reason


# ==============================================================================
# Item 3: an adapter exception denies whatever the policy says
# ==============================================================================

ALLOW_ALL_POLICY = "RULE ALLOW-RUN : EVERYONE can run_command ON ANY -> allow ;\n"


def test_adapter_error_denies_without_protected_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("simulated adapter failure")

    monkeypatch.setattr(adapter_mod, "_classify_shell", boom)
    payload = _payload("run_command", {"CommandLine": "echo hi"}, SPIKE_WS)
    dec = decide(payload, ALLOW_ALL_POLICY, NOW, home=HOME, package_dir=PKG_DIR)
    assert dec.decision == "deny", repr(dec)
    assert dec.reason is not None and "adapter" in dec.reason.lower()


def test_adapter_error_still_denies_with_bundled_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("simulated adapter failure")

    monkeypatch.setattr(adapter_mod, "_classify_shell", boom)
    payload = _payload("run_command", {"CommandLine": "echo hi"}, SPIKE_WS)
    dec = decide(payload, BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), NOW, home=HOME, package_dir=PKG_DIR)
    assert dec.decision == "deny", repr(dec)
