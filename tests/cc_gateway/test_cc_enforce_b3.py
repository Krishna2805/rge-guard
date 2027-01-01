"""Step B3 S4: Claude Code enforce mode (opt-in). `rge cc install --enforce` registers the hook with `--mode enforce`;
the hook then answers PreToolUse with permissionDecision deny / ask (exit 0 + JSON); allow stays silent (Claude
Code's own permission flow continues). Log-only stays the default and stays silent."""

from __future__ import annotations

import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.cc import install as ci
from rge.cc.hook import entry, main

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def env(tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "proj"
    for d in (".claude", "docs", "tools"):
        (root / d).mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    return {"root": root, "home": home, "logs": tmp_path / "logs"}


def _payload(env: dict[str, Path], command: str) -> dict[str, Any]:
    return {"session_id": "s1", "tool_use_id": "t1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]),
            "tool_name": "Bash", "tool_input": {"command": command}}


def _run(env: dict[str, Path], stdin_text: str, mode: str) -> tuple[int, str, str, list[dict[str, Any]]]:
    out, err = io.StringIO(), io.StringIO()
    rc = main(stdin=io.StringIO(stdin_text), stdout=out, stderr=err, environ={"CLAUDE_PROJECT_DIR": str(env["root"])},
              home=str(env["home"]), log_dir=str(env["logs"]), now=NOW, mode=mode)
    lines = [json.loads(ln) for f in sorted(env["logs"].glob("*.jsonl")) for ln in f.read_text(encoding="utf-8").splitlines()]
    return rc, out.getvalue(), err.getvalue(), lines


def _decision(out: str) -> dict[str, Any]:
    data = json.loads(out)
    hso = data["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    return hso


def test_enforce_denies_a_protected_delete(env: dict[str, Path]) -> None:
    rc, out, err, lines = _run(env, json.dumps(_payload(env, "rm -f .claude/settings.json")), "enforce")
    assert rc == 0 and err == ""
    hso = _decision(out)
    assert hso["permissionDecision"] == "deny"
    assert "DENY-PROTECTED" in hso["permissionDecisionReason"]
    assert lines[-1]["mode"] == "enforce" and lines[-1]["emitted"] == "deny"


def test_enforce_denies_a_script_that_surely_writes_protected_and_names_the_line(env: dict[str, Path]) -> None:
    # the default Claude Code rules protect .claude (docs is an Antigravity rule); batch 4 item 4: a sure write is denied
    (env["root"] / "tools" / "fix.py").write_text("import os\nopen('.claude/hooks/x.json', 'w').write('x')\n",
                                                  encoding="utf-8")
    rc, out, _, _ = _run(env, json.dumps(_payload(env, "python tools/fix.py")), "enforce")
    hso = _decision(out)
    assert rc == 0 and hso["permissionDecision"] == "deny"
    assert "tools/fix.py line 2: .claude/hooks/x.json written by open()" in hso["permissionDecisionReason"]


def test_enforce_asks_for_a_script_that_writes_an_instruction_file_and_names_the_line(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "fix.py").write_text("import os\nopen('CLAUDE.md', 'w').write('x')\n", encoding="utf-8")
    rc, out, _, _ = _run(env, json.dumps(_payload(env, "python tools/fix.py")), "enforce")
    hso = _decision(out)
    assert rc == 0 and hso["permissionDecision"] == "ask"
    assert "tools/fix.py line 2: CLAUDE.md written by open()" in hso["permissionDecisionReason"]


def test_enforce_is_silent_on_allow(env: dict[str, Path]) -> None:
    rc, out, err, lines = _run(env, json.dumps(_payload(env, "ls")), "enforce")
    assert (rc, out, err) == (0, "", "")
    assert lines[-1]["emitted"] == "none"


@pytest.mark.parametrize("stdin_text", ["not json", "[]", json.dumps({"tool_name": 5})])
def test_enforce_asks_when_the_call_cannot_be_checked(env: dict[str, Path], stdin_text: str) -> None:
    rc, out, _, _ = _run(env, stdin_text, "enforce")
    assert rc == 0 and _decision(out)["permissionDecision"] == "ask"


def test_log_only_stays_silent(env: dict[str, Path]) -> None:
    rc, out, err, lines = _run(env, json.dumps(_payload(env, "rm -f .claude/settings.json")), "log-only")
    assert (rc, out, err) == (0, "", "")
    assert lines[-1]["decision"] == "deny" and lines[-1]["mode"] == "log-only" and lines[-1]["emitted"] == "none"


def test_entry_reads_the_mode(env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_main(stdin: Any, stdout: Any, stderr: Any, **kw: Any) -> int:
        seen.update(kw)
        return 0

    monkeypatch.setattr("rge.cc.hook.main", fake_main)
    entry(["pkg", "--registration-id", "x", "--mode", "enforce"])
    assert seen.get("mode") == "enforce"
    entry(["pkg", "--registration-id", "x"])
    assert seen.get("mode") == "log-only"
    entry(["pkg", "--mode", "surprise"])
    assert seen.get("mode") == "log-only"  # unknown modes never enforce


def test_cli_install_enforce_and_back(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main as cli_main

    proj, home = tmp_path / "proj", tmp_path / "home"
    proj.mkdir()
    home.mkdir()
    local = proj / ".claude" / "settings.local.json"

    def modes() -> list[str]:
        s = json.loads(local.read_text(encoding="utf-8"))
        return [ci._mode_of(h) for g in s["hooks"]["PreToolUse"] for h in g["hooks"] if ci.is_rge_handler(h)]

    assert cli_main(["cc", "install", str(proj), "--home", str(home), "--no-self-test"]) == 0
    assert modes() == ["enforce"]  # the default
    assert cli_main(["cc", "install", str(proj), "--home", str(home), "--no-self-test", "--log-only"]) == 0
    assert modes() == ["log-only"]
    assert cli_main(["cc", "install", str(proj), "--home", str(home), "--no-self-test"]) == 0
    assert modes() == ["log-only"]  # a plain install keeps the mode that was chosen
    assert cli_main(["cc", "install", str(proj), "--home", str(home), "--no-self-test", "--enforce"]) == 0
    assert modes() == ["enforce"]
    assert cli_main(["cc", "install", str(proj), "--home", str(home), "--no-self-test", "--log-only"]) == 0
    assert modes() == ["log-only"]
    try:  # the two flags exclude each other (argparse error -> non-zero, whether raised or returned)
        rc = cli_main(["cc", "install", str(proj), "--home", str(home), "--enforce", "--log-only"])
    except SystemExit as exc:
        rc = exc.code
    assert rc not in (0, None)
    assert modes() == ["log-only"]


def test_enforce_self_test_passes(tmp_path: Path) -> None:
    proj, home = tmp_path / "proj", tmp_path / "home"
    proj.mkdir()
    home.mkdir()
    out, err = io.StringIO(), io.StringIO()
    rc = ci.install(project_dir=str(proj), home=str(home), python_exe=sys.executable, pkg_parent=str(REPO_ROOT / "src"),
                    mode="enforce", self_test=True, out=out, err=err)
    assert rc == 0, (out.getvalue(), err.getvalue())
    assert "Self-test: passed" in out.getvalue()
