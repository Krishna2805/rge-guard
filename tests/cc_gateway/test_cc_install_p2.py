"""Batch 2 P2: `rge cc install|uninstall|status` registers the log-only Claude Code hook in a settings file.

Design (record in dev/B2_EVIDENCE.txt): exec form (absolute python.exe + args, no shell); a frozen bootstrap that never
goes through argparse and exits 0 on any failure (Claude Code treats exit 2 from PreToolUse as a block); matcher "*";
no onFailure; existing settings merged, never replaced; backup + atomic write; uninstall removes only RGE handlers.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from rge.cc import install as ci

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_PARENT = str(REPO_ROOT / "src")
GUARD = {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "bash \"$HOME/.claude/hooks/g.sh\""}]}


class Box:
    def __init__(self, tmp: Path) -> None:
        self.home = tmp / "home"
        self.proj = tmp / "proj"
        self.home.mkdir()
        self.proj.mkdir()
        self.out, self.err = io.StringIO(), io.StringIO()

    def run(self, fn: Any, **kw: Any) -> int:
        kw.setdefault("project_dir", str(self.proj))
        kw.setdefault("home", str(self.home))
        kw.setdefault("out", self.out)
        kw.setdefault("err", self.err)
        if fn is ci.install:
            kw.setdefault("python_exe", sys.executable)
            kw.setdefault("pkg_parent", PKG_PARENT)
            kw.setdefault("self_test", False)
        return fn(**kw)

    def local(self) -> Path:
        return self.proj / ".claude" / "settings.local.json"

    def read(self, p: Path) -> Any:
        return json.loads(p.read_text(encoding="utf-8"))


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


def _rge_handlers(settings: Any) -> list[dict]:
    return [h for g in settings.get("hooks", {}).get("PreToolUse", []) for h in g.get("hooks", []) if ci.is_rge_handler(h)]


# --- install ------------------------------------------------------------------------------------------------------


def test_fresh_local_install_writes_exec_form(box: Box) -> None:
    assert box.run(ci.install) == 0
    s = box.read(box.local())
    groups = s["hooks"]["PreToolUse"]
    assert len(groups) == 1 and groups[0]["matcher"] == "*"
    (h,) = groups[0]["hooks"]
    assert h["type"] == "command" and h["command"] == sys.executable
    assert h["args"][:4] == ["-I", "-X", "utf8", "-c"] and "rge.cc.hook" in h["args"][4]
    assert h["args"][5] == PKG_PARENT
    assert ci.MARKER in h["args"] and h["args"][-2:] == ["--mode", "enforce"]  # Krishna, 2026-12-31
    assert "onFailure" not in h and 1 <= h["timeout"] <= 30
    assert "gitignore" in box.out.getvalue().lower()  # a hand-created settings.local.json is not ignored by itself


@pytest.mark.parametrize("scope, rel", [("user", "home/.claude/settings.json"), ("project", "proj/.claude/settings.json")])
def test_other_scopes(box: Box, scope: str, rel: str) -> None:
    assert box.run(ci.install, scope=scope) == 0
    p = box.home.parent / rel
    assert len(_rge_handlers(box.read(p))) == 1
    assert not box.local().exists()


def test_existing_settings_are_kept(box: Box) -> None:
    box.local().parent.mkdir()
    before = {"permissions": {"allow": ["Bash(ls:*)"]}, "hooks": {"PreToolUse": [GUARD], "Stop": [{"hooks": []}]}}
    box.local().write_text(json.dumps(before), encoding="utf-8")
    assert box.run(ci.install) == 0
    s = box.read(box.local())
    assert s["permissions"] == before["permissions"] and s["hooks"]["Stop"] == before["hooks"]["Stop"]
    assert s["hooks"]["PreToolUse"][0] == GUARD and len(_rge_handlers(s)) == 1


def test_rerun_is_a_no_op(box: Box) -> None:
    box.run(ci.install)
    data = box.local().read_bytes()
    assert box.run(ci.install) == 0
    assert box.local().read_bytes() == data
    assert "already installed" in box.out.getvalue()
    assert not (box.home / ".rge" / "backups").exists()


def test_stale_entry_is_updated_in_place_with_backup(box: Box) -> None:
    box.run(ci.install, python_exe=r"C:\old\python.exe")
    box.run(ci.install)
    s = box.read(box.local())
    hs = _rge_handlers(s)
    assert len(hs) == 1 and hs[0]["command"] == sys.executable
    backups = list((box.home / ".rge" / "backups").iterdir())
    assert len(backups) == 1 and "old" in backups[0].read_text(encoding="utf-8")


def test_duplicate_rge_entries_are_collapsed(box: Box) -> None:
    h = ci.hook_handler(sys.executable, PKG_PARENT)
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "*", "hooks": [h]}, GUARD, {"matcher": "Bash", "hooks": [dict(h, command=r"C:\x\python.exe")]}]}}),
        encoding="utf-8")
    assert box.run(ci.install) == 0
    s = box.read(box.local())
    assert len(_rge_handlers(s)) == 1 and GUARD in s["hooks"]["PreToolUse"]
    assert len(s["hooks"]["PreToolUse"]) == 2  # the group emptied by the removal is dropped


@pytest.mark.parametrize("text", [
    "{not json", "[1, 2]", '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}', '{"a": 1, "a": 2}',
    '{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": {}}]}}',
])
def test_malformed_settings_are_refused_untouched(box: Box, text: str) -> None:
    box.local().parent.mkdir()
    box.local().write_text(text, encoding="utf-8")
    assert box.run(ci.install) != 0
    assert box.local().read_text(encoding="utf-8") == text
    assert box.err.getvalue()


def test_bom_and_blank_files(box: Box) -> None:
    box.local().parent.mkdir()
    box.local().write_bytes(b"\xef\xbb\xbf" + json.dumps({"model": "x"}).encode())
    assert box.run(ci.install) == 0
    raw = box.local().read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and json.loads(raw)["model"] == "x"
    p = box.home / ".claude" / "settings.json"
    p.parent.mkdir()
    p.write_text("  \n", encoding="utf-8")
    assert box.run(ci.install, scope="user") == 0 and len(_rge_handlers(box.read(p))) == 1


def test_dry_run_writes_nothing(box: Box) -> None:
    assert box.run(ci.install, dry_run=True) == 0
    assert not box.local().exists() and ci.MARKER in box.out.getvalue()


def test_concurrent_change_aborts_the_write(box: Box, tmp_path: Path) -> None:
    p = tmp_path / "s.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(ci.SettingsChanged):
        ci.write_settings(p, {"a": 1}, original=b"{ }", backup_dir=tmp_path / "b")
    assert p.read_text(encoding="utf-8") == "{}"


# --- uninstall ----------------------------------------------------------------------------------------------------


def test_uninstall_removes_only_rge(box: Box) -> None:
    box.local().parent.mkdir()
    h = ci.hook_handler(sys.executable, PKG_PARENT)
    box.local().write_text(json.dumps({"model": "m", "hooks": {"PreToolUse": [
        GUARD, {"matcher": "*", "hooks": [h, {"type": "command", "command": "echo hi"}]}]}}), encoding="utf-8")
    assert box.run(ci.uninstall) == 0
    s = box.read(box.local())
    assert s["model"] == "m" and _rge_handlers(s) == []
    assert s["hooks"]["PreToolUse"] == [GUARD, {"matcher": "*", "hooks": [{"type": "command", "command": "echo hi"}]}]


def test_uninstall_prunes_empty_containers(box: Box) -> None:
    box.run(ci.install)
    assert box.run(ci.uninstall) == 0
    assert box.read(box.local()) == {}


def test_uninstall_when_absent(box: Box) -> None:
    assert box.run(ci.uninstall) == 0
    assert "no rge entry" in box.out.getvalue().lower() and not box.local().exists()


def test_uninstall_all_scopes(box: Box) -> None:
    for sc in ("local", "user", "project"):
        box.run(ci.install, scope=sc)
    assert box.run(ci.uninstall, scope="all") == 0
    for p in (box.local(), box.home / ".claude" / "settings.json", box.proj / ".claude" / "settings.json"):
        assert _rge_handlers(box.read(p)) == []


# --- the registered command itself (fail-open, silent) ------------------------------------------------------------


def _run_handler(h: dict, stdin: str, tmp: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, USERPROFILE=str(tmp / "uhome"), HOME=str(tmp / "uhome"), CLAUDE_PROJECT_DIR=str(tmp))
    (tmp / "uhome").mkdir(exist_ok=True)
    return subprocess.run([h["command"], *h["args"], *(extra or [])], input=stdin.encode("utf-8"),
                          capture_output=True, env=env, cwd=str(tmp), timeout=60)


def test_handler_logs_silently(tmp_path: Path) -> None:
    h = ci.hook_handler(sys.executable, PKG_PARENT)
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(tmp_path / ".claude" / "settings.json")},
               "cwd": str(tmp_path), "session_id": "s\u00e9"}
    r = _run_handler(h, json.dumps(payload, ensure_ascii=False), tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"", b""), r
    logs = list((tmp_path / "uhome" / ".rge" / "logs" / "claude-code").glob("*.jsonl"))
    rec = json.loads(logs[0].read_text(encoding="utf-8").splitlines()[0])
    assert rec["decision"] == "deny" and rec["session_id"] == "s\u00e9"


@pytest.mark.parametrize("case", ["bad package dir", "garbage stdin", "unknown flags"])
def test_handler_never_blocks(tmp_path: Path, case: str) -> None:
    h = ci.hook_handler(sys.executable, str(tmp_path / "nowhere") if case == "bad package dir" else PKG_PARENT)
    stdin = "{{{" if case == "garbage stdin" else json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf .claude"}})
    r = _run_handler(h, stdin, tmp_path, ["--future-flag", "x"] if case == "unknown flags" else None)
    assert (r.returncode, r.stdout) == (0, b""), r


# step B3 S4: enforce mode (opt-in) answers; it never fails open silently
@pytest.mark.parametrize("case, expected", [("enforce mode", "deny"), ("enforce, bad package dir", "ask"),
                                            ("enforce, garbage stdin", "ask")])
def test_enforce_handler_answers(tmp_path: Path, case: str, expected: str) -> None:
    h = ci.hook_handler(sys.executable, str(tmp_path / "nowhere") if "bad package" in case else PKG_PARENT, mode="enforce")
    stdin = "{{{" if "garbage" in case else json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf .claude"}})
    r = _run_handler(h, stdin, tmp_path)
    assert r.returncode == 0, r
    ans = json.loads(r.stdout.decode("utf-8"))["hookSpecificOutput"]
    assert ans["hookEventName"] == "PreToolUse" and ans["permissionDecision"] == expected, ans


def test_self_test_passes_for_a_working_handler(box: Box) -> None:
    ok, detail = ci.self_test(ci.hook_handler(sys.executable, PKG_PARENT))
    assert ok, detail


def test_self_test_detects_a_dead_handler(tmp_path: Path) -> None:
    ok, detail = ci.self_test(ci.hook_handler(sys.executable, str(tmp_path / "nowhere")))
    assert not ok and "no log" in detail


# --- status and CLI -----------------------------------------------------------------------------------------------


def test_status_lists_entries(box: Box) -> None:
    box.run(ci.install, python_exe=r"C:\gone\python.exe", mode="log-only")
    box.out = io.StringIO()
    assert box.run(ci.status) == 0
    text = box.out.getvalue()
    assert "settings.local.json" in text and "missing" in text and "log-only" in text


def test_cli_wiring(box: Box, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main

    assert main(["cc", "install", str(box.proj), "--home", str(box.home), "--no-self-test"]) == 0
    assert len(_rge_handlers(box.read(box.local()))) == 1
    assert main(["cc", "uninstall", str(box.proj), "--home", str(box.home)]) == 0
    assert main(["cc", "status", str(box.proj), "--home", str(box.home)]) == 0


# --- hostile review round (GPT-6.2 Sol max, GPT-6 Astra max; record in dev/B2_EVIDENCE.txt) -----------------------


@pytest.mark.parametrize("text", [
    '{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [null]}]}}',  # S12
    '{"model": NaN}',  # S13
    '{"n": 1e400}',
])
def test_review_more_malformed_files_are_refused(box: Box, text: str) -> None:
    box.local().parent.mkdir()
    box.local().write_text(text, encoding="utf-8")
    assert box.run(ci.install) != 0 and box.local().read_text(encoding="utf-8") == text


def test_review_unencodable_settings_leave_no_backup(box: Box) -> None:  # S14
    box.local().parent.mkdir()
    box.local().write_text('{"x": "\\ud800"}', encoding="utf-8")  # a JSON escape for a lone surrogate
    assert box.run(ci.install) != 0
    assert not (box.home / ".rge" / "backups").exists()
    assert [p.name for p in box.local().parent.iterdir()] == ["settings.local.json"]


def test_review_marker_alone_is_not_ownership(box: Box) -> None:  # S15
    other = {"type": "command", "command": "audit.exe", "args": ["--note", ci.MARKER, "rge.cc.hook"]}
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [other]}]}}), encoding="utf-8")
    assert box.run(ci.uninstall) == 0
    assert other in box.read(box.local())["hooks"]["PreToolUse"][0]["hooks"]


def test_review_other_scope_is_reported(box: Box) -> None:  # S17
    box.run(ci.install, scope="user", python_exe=r"C:\other\python.exe")
    box.out = io.StringIO()
    box.run(ci.install)
    assert "also registered" in box.out.getvalue() + box.err.getvalue()


def test_review_repair_keeps_catch_all_coverage(box: Box) -> None:  # S18
    h = ci.hook_handler(r"C:\old\python.exe", PKG_PARENT)
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [h, {"type": "command", "command": "echo b"}]},
        {"matcher": "*", "hooks": [dict(h)]}]}}), encoding="utf-8")
    assert box.run(ci.install) == 0
    groups = box.read(box.local())["hooks"]["PreToolUse"]
    assert {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo b"}]} in groups
    owners = [g for g in groups if any(ci.is_rge_handler(x) for x in g["hooks"])]
    assert len(owners) == 1 and owners[0]["matcher"] == "*" and len(_rge_handlers(box.read(box.local()))) == 1


def test_review_backups_never_collide(box: Box, tmp_path: Path) -> None:  # S22
    p = tmp_path / "s.json"
    for i in range(3):
        p.write_text(json.dumps({"i": i}), encoding="utf-8")
        ci.write_settings(p, {"i": i + 10}, original=p.read_bytes(), backup_dir=tmp_path / "b", label="user")
    assert len(list((tmp_path / "b").iterdir())) == 3


def test_review_failed_replace_leaves_no_staging_file(box: Box, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # S27
    d = tmp_path / "only"
    d.mkdir()
    p = d / "s.json"
    p.write_text("{}", encoding="utf-8")

    def boom(*a: Any) -> None:
        raise PermissionError("locked")

    monkeypatch.setattr(ci.os, "replace", boom)
    with pytest.raises(OSError):
        ci.write_settings(p, {"a": 1}, original=b"{}", backup_dir=tmp_path / "b")
    assert [x.name for x in d.iterdir()] == ["s.json"] and p.read_text(encoding="utf-8") == "{}"


def test_review_unreadable_file_does_not_stop_other_scopes(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:  # S28
    for sc in ("local", "user"):
        box.run(ci.install, scope=sc)
    real = Path.read_bytes

    def locked(self: Path) -> bytes:
        if self.name == "settings.local.json":
            raise PermissionError("locked")
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", locked)
    assert box.run(ci.uninstall, scope="all") == 1
    monkeypatch.undo()
    assert _rge_handlers(box.read(box.home / ".claude" / "settings.json")) == []


def test_review_status_checks_the_package(box: Box, tmp_path: Path) -> None:  # S39
    box.run(ci.install, pkg_parent=str(tmp_path / "gone"))
    box.out = io.StringIO()
    box.run(ci.status)
    assert "package missing" in box.out.getvalue()


def test_review_exact_defaults_and_bytes(box: Box) -> None:  # S40, S42, S43
    box.local().parent.mkdir()
    original = json.dumps({"model": "m"}) + "\n\n"
    box.local().write_text(original, encoding="utf-8")
    box.run(ci.install)
    (h,) = _rge_handlers(box.read(box.local()))
    assert h["timeout"] == ci.TIMEOUT == 10
    (b,) = list((box.home / ".rge" / "backups").iterdir())
    assert b.read_text(encoding="utf-8") == original
    st = box.local().stat().st_mtime_ns
    box.run(ci.install)
    assert box.local().stat().st_mtime_ns == st


def test_review_repair_keeps_position(box: Box) -> None:  # S41
    h = ci.hook_handler(r"C:\old\python.exe", PKG_PARENT)
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "*", "hooks": [{"type": "command", "command": "first"}, h, {"type": "command", "command": "last"}]}]}}),
        encoding="utf-8")
    box.run(ci.install)
    hs = box.read(box.local())["hooks"]["PreToolUse"][0]["hooks"]
    assert [x.get("command") for x in hs] == ["first", sys.executable, "last"]


def test_review_uninstall_keeps_unrelated_args_handlers(box: Box) -> None:  # S45
    other = {"type": "command", "command": "node", "args": ["lint.js", "--fix"]}
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [other]}]}}), encoding="utf-8")
    box.run(ci.install)
    box.run(ci.uninstall)
    assert box.read(box.local())["hooks"]["PreToolUse"] == [{"matcher": "*", "hooks": [other]}]


@pytest.mark.parametrize("extra, mode", [(["--future-flag", "x"], "log-only"), (None, "enforce")])
def test_review_unknown_args_and_modes_still_log(tmp_path: Path, extra: list[str] | None, mode: str) -> None:  # S46
    h = ci.hook_handler(sys.executable, PKG_PARENT, mode=mode)
    r = _run_handler(h, json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a"}, "tool_use_id": "t9"}), tmp_path, extra)
    assert (r.returncode, r.stdout) == (0, b"")
    logs = list((tmp_path / "uhome" / ".rge" / "logs" / "claude-code").glob("*.jsonl"))
    assert logs and '"t9"' in logs[0].read_text(encoding="utf-8")


def test_review_cli_default_package_parent_works(box: Box) -> None:  # S47: the CLI path with the real self-test
    from rge.cli import main

    assert main(["cc", "install", str(box.proj), "--home", str(box.home)]) == 0


def test_review_dry_run_creates_nothing(box: Box) -> None:  # S48
    box.run(ci.install, dry_run=True)
    assert not (box.proj / ".claude").exists() and not (box.home / ".rge").exists()


# --- GPT-6 Astra round (A7, A10, A11, A14, A17, A19, A20) ---------------------------------------------------------


def test_astra_non_string_matcher_is_refused(box: Box) -> None:  # A7
    text = '{"hooks": {"PreToolUse": [{"matcher": 12, "hooks": []}]}}'
    box.local().parent.mkdir()
    box.local().write_text(text, encoding="utf-8")
    assert box.run(ci.install) != 0 and box.local().read_text(encoding="utf-8") == text


@pytest.mark.parametrize("old, kept", [(30, 30), (3600, ci.TIMEOUT), (0, ci.TIMEOUT)])
def test_astra_repaired_timeout_is_bounded(box: Box, old: int, kept: int) -> None:  # A10
    h = dict(ci.hook_handler(r"C:\old\python.exe", PKG_PARENT), timeout=old)
    box.local().parent.mkdir()
    box.local().write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [h]}]}}), encoding="utf-8")
    box.run(ci.install)
    assert _rge_handlers(box.read(box.local()))[0]["timeout"] == kept


def _fake_pkg(root: Path, body: str) -> str:
    (root / "rge" / "cc").mkdir(parents=True)
    (root / "rge" / "__init__.py").write_text("", encoding="utf-8")
    (root / "rge" / "cc" / "__init__.py").write_text("", encoding="utf-8")
    (root / "rge" / "cc" / "hook.py").write_text(body, encoding="utf-8")
    return str(root)


@pytest.mark.parametrize("body", [
    "print('diagnostic')\nraise ImportError('broken')\n",  # A11: output during a failed import
    "print('noise at import')\ndef entry(argv):\n    pass\n",
    "import sys\ndef entry(argv):\n    raise SystemExit(2)\n",  # A19: SystemExit from the hook
    "def entry(argv):\n    raise KeyboardInterrupt\n",
])
def test_astra_broken_packages_stay_silent(tmp_path: Path, body: str) -> None:
    h = ci.hook_handler(sys.executable, _fake_pkg(tmp_path / "fake", body))
    r = _run_handler(h, json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a"}}), tmp_path)
    assert (r.returncode, r.stdout) == (0, b""), r


def test_astra_self_test_needs_exactly_one_valid_record(tmp_path: Path) -> None:  # A14
    body = ("import json, os, sys\n"
            "def entry(argv):\n"
            "    p = json.loads(sys.stdin.read())\n"
            "    d = os.path.join(os.path.expanduser('~'), '.rge', 'logs', 'claude-code')\n"
            "    os.makedirs(d, exist_ok=True)\n"
            "    with open(os.path.join(d, 'x.jsonl'), 'a', encoding='utf-8') as f:\n"
            "        f.write('garbage \"rge-self-test\"\\n')\n")
    ok, detail = ci.self_test(ci.hook_handler(sys.executable, _fake_pkg(tmp_path / "fake", body)))
    assert not ok, detail


def test_astra_install_runs_the_self_test(box: Box) -> None:  # A17
    assert box.run(ci.install, self_test=True) == 0
    assert "Self-test: passed" in box.out.getvalue()


def test_astra_non_ascii_package_path_is_kept(box: Box) -> None:  # A20
    pkg = str(box.home.parent / "\u5de5\u5177" / "src")
    box.run(ci.install, pkg_parent=pkg)
    assert _rge_handlers(box.read(box.local()))[0]["args"][5] == pkg
