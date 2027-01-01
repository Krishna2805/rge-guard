"""Item 18: a missing rge_hook.cmd must block. The Antigravity app 2.40.0 runs the tool call when the hook command
fails (live check 7, 2026-12-25), so the command in hooks.json carries its own fallback deny."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

import rge.agy.install as agy_install
from rge.agy.install import NOTES, install, uninstall

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="the wrapper is a .cmd file")

# "app" reproduces the error text in the app's log (the path keeps its quotes, no backslashes); the plain form, what a
# host that adds no quotes of its own sends, does not.
HOSTS = {"app": 'cmd /c "{}"', "plain": "cmd /c {}"}


def _init(ws: Path, **kw: object) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    assert install(project_dir=ws, stdout=io.StringIO(), stderr=io.StringIO(), **kw) == 0  # type: ignore[arg-type]


def _command(ws: Path) -> str:
    data = json.loads((ws / ".agents" / "hooks.json").read_text(encoding="utf-8"))
    return data["rge"]["PreToolUse"][0]["hooks"][0]["command"]


def _call(command: str, ws: Path, host: str, target: str) -> dict:
    """Run the hook command as the host does; exactly one JSON answer and exit code 0, or the host ignores it."""
    payload = {"workspacePaths": [str(ws)], "toolCall": {"name": "write_file", "args": {
        "Path": str(ws / target), "Content": "x"}}}
    p = subprocess.run(HOSTS[host].format(command), input=json.dumps(payload).encode("utf-8"), capture_output=True,
                       cwd=str(ws.parent), timeout=60)
    lines = [ln for ln in p.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    assert p.returncode == 0, p.stderr
    assert len(lines) == 1, f"{lines!r} stderr={p.stderr!r}"
    return json.loads(lines[0])


@windows_only
@pytest.mark.parametrize("host", list(HOSTS))
@pytest.mark.parametrize("name", ["plain", "with space", "a&b", "100%x", "(p) q", "a^b", "it's!", "caf\u00e9 \u65e5\u672c"])
def test_present_answers_and_missing_blocks(tmp_path: Path, host: str, name: str) -> None:
    ws = tmp_path / name
    _init(ws)
    command = _command(ws)
    blocked = _call(command, ws, host, ".agents/a.md")
    assert blocked["decision"] == "deny" and "DENY-PROTECTED-WRITE" in blocked["reason"]
    assert _call(command, ws, host, "src/a.py") == {"decision": "allow"}
    (ws / ".agents" / "rge_hook.cmd").rename(ws / ".agents" / "rge_hook.off")
    gone = _call(command, ws, host, "src/a.py")
    assert gone["decision"] == "deny" and "rge init --force" in gone["reason"] and "restart" in gone["reason"]


@windows_only
@pytest.mark.parametrize("host", list(HOSTS))
def test_moved_project_blocks(tmp_path: Path, host: str) -> None:
    _init(tmp_path / "old")
    (tmp_path / "old").rename(tmp_path / "new")
    ws = tmp_path / "new"
    assert _call(_command(ws), ws, host, "src/a.py")["decision"] == "deny"


@windows_only
@pytest.mark.parametrize("host", list(HOSTS))
def test_broken_python_gives_one_answer(tmp_path: Path, host: str) -> None:
    """The wrapper's own deny must not be followed by the fallback: two JSON lines are no valid answer."""
    ws = tmp_path / "ws"
    _init(ws, python_exe=str(tmp_path / "gone" / "python.exe"))
    out = _call(_command(ws), ws, host, "src/a.py")
    assert out["decision"] == "deny" and "install RGE again" in out["reason"]


@windows_only
@pytest.mark.parametrize("host", list(HOSTS))
def test_variable_name_in_the_path_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    """cmd replaces %NAME% in the path, so the wrapper is not found. RGE does not escape it; it must block."""
    monkeypatch.setenv("RGE_B18", "elsewhere")
    ws = tmp_path / "%RGE_B18%"
    _init(ws)
    assert _call(_command(ws), ws, host, "src/a.py")["decision"] == "deny"


@pytest.mark.parametrize("name,warns", [("%B18%", True), ("a%B18%b", True), ("100%x", False), ("plain", False)])
def test_init_warns_about_a_variable_in_the_path(tmp_path: Path, name: str, warns: bool) -> None:
    """Sonnet: running rge init again cannot repair such a project, so init has to say what does."""
    (tmp_path / name).mkdir()
    err = io.StringIO()
    assert install(project_dir=tmp_path / name, stdout=io.StringIO(), stderr=err) == 0
    assert ("rename the folder and run rge init --force" in err.getvalue()) is warns


@windows_only
@pytest.mark.parametrize("host", list(HOSTS))
def test_missing_wrapper_blocks_a_large_write(tmp_path: Path, host: str) -> None:
    """Sonnet: nothing reads the input then, so the host's write may fail; the answer must still arrive."""
    ws = tmp_path / "ws"
    _init(ws)
    (ws / ".agents" / "rge_hook.cmd").unlink()
    payload = json.dumps({"workspacePaths": [str(ws)], "toolCall": {"name": "write_file", "args": {
        "Path": str(ws / "a.txt"), "Content": "x" * 200_000}}})
    p = subprocess.run(HOSTS[host].format(_command(ws)), input=payload.encode("utf-8"), capture_output=True, timeout=60)
    assert p.returncode == 0 and json.loads(p.stdout)["decision"] == "deny"


@pytest.mark.parametrize("old", [False, True])
def test_uninstall_recognises_both_command_forms(tmp_path: Path, old: bool) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    home.mkdir()
    _init(ws)
    if old:  # as rge init wrote it before item 18
        hooks = ws / ".agents" / "hooks.json"
        data = json.loads(hooks.read_text(encoding="utf-8"))
        data["rge"]["PreToolUse"][0]["hooks"][0]["command"] = f'"{ws.resolve() / ".agents" / "rge_hook.cmd"}"'
        hooks.write_text(json.dumps(data), encoding="utf-8")
        _init(ws, force=True)
        assert "||" in _command(ws)  # init --force upgrades it
        hooks.write_text(json.dumps(data), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert uninstall(project_dir=ws, home=str(home), stdout=out, stderr=err) == 0, err.getvalue()
    assert list((ws / ".agents").iterdir()) == []


@pytest.mark.parametrize("change", [
    lambda c: c + " & my.cmd",
    lambda c: "my.cmd & " + c,
    lambda c: c.replace('"deny"', '"allow"'),
    lambda c: c.replace('"deny"', '"DENY"'),  # Hydrogen round 1
    lambda c: c.replace("||", "&&"),
    lambda c: c.replace('("', '("D:x\\', 1),
])
def test_a_changed_command_is_not_recognised(tmp_path: Path, change) -> None:  # type: ignore[no-untyped-def]
    _init(tmp_path / "ws")
    entry = json.loads((tmp_path / "ws" / ".agents" / "hooks.json").read_text(encoding="utf-8"))["rge"]
    assert agy_install._is_rge_entry(entry)
    handler = entry["PreToolUse"][0]["hooks"][0]
    handler["command"] = change(handler["command"])
    assert not agy_install._is_rge_entry(entry)


def test_messages_do_not_claim_a_restart_is_needed(tmp_path: Path) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    home.mkdir()
    _init(ws)
    out = io.StringIO()
    assert uninstall(project_dir=ws, home=str(home), stdout=out, stderr=io.StringIO()) == 0
    assert "blocks every tool call" not in out.getvalue()
    assert "rereads hooks.json by itself" in out.getvalue()
    assert not NOTES[0].startswith("1. Restart the host")
    assert "DENY-PROTECTED-WRITE" in NOTES[0]  # the fallback also blocks, so the check must name the rule
