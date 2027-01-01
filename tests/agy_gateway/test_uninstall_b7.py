"""Batch 4 item 7: `rge uninstall` undoes `rge init` for Antigravity (hook entry, wrapper, unchanged default rule
file) and keeps the audit log, a rule file someone changed, and anything it cannot remove safely.

Round 2 (Astra + Hydrogen): a shared wrapper keeps the rules too; linked .agents / hooks.json are refused; the "rge"
entry must have the exact shape rge init writes; files are checked again right before each change; non-finite
numbers are refused; temporary and partial backup files are removed; inspection errors stop the uninstall; wrapper
paths must be what the installer writes; historical rule files are fixtures."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from pathlib import Path

import pytest

import rge.agy.install as agy_install
import rge.cc.install as cc_install
from rge.agy.install import (
    DEFAULT_POLICY_SHA256,
    DEFAULT_POLICY_TEMPLATE,
    NOTES,
    install,
    is_default_policy,
    is_rge_wrapper,
    uninstall,
)
from rge.cli import main as cli_main

HISTORY = Path(__file__).resolve().parent / "fixtures" / "b7_history"
# "item10": the file without the no-op approval clause (its commit hash is not known when the fixture is written).
HISTORY_COMMITS = ["8741db5", "35dddef", "986dbe4", "d02f10f", "7b0830e", "item10", "item20", "item33", "item34"]
DENY_LINE = '{"decision":"deny","reason":"RGE hook failed - blocked (fail closed)"}'
BOOT = "import sys;sys.path.insert(0,sys.argv[1]);from rge.cli import main;sys.exit(main(['hook']))"
EXTRA_RULE = "RULE MINE : EVERYONE cannot write_file ON Protected -> deny ;\n"


def _init(project: Path) -> None:
    assert install(project_dir=project, stdout=io.StringIO(), stderr=io.StringIO()) == 0


def _run(project: Path, home: Path, dry_run: bool = False) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    rc = uninstall(project_dir=project, dry_run=dry_run, home=str(home), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _snapshot(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in folder.iterdir() if p.is_file()}


def _hooks(project: Path) -> Path:
    return project / ".agents" / "hooks.json"


def _set_hooks(project: Path, data: object) -> None:
    _hooks(project).write_text(json.dumps(data), encoding="utf-8")


def _rge_entry(project: Path) -> dict:
    return json.loads(_hooks(project).read_text(encoding="utf-8"))["rge"]


def _wrapper(py: str, pkg: str, form: int = 2) -> bytes:
    if form == 0:
        lines = ["@echo off", f'set "PYTHONPATH={pkg}"', f'"{py}" -X utf8 -m rge hook', f"if errorlevel 1 echo {DENY_LINE}"]
    else:
        tail = "if errorlevel 1" if form == 1 else "if %errorlevel% neq 0"
        lines = ["@echo off", f'"{py}" -I -X utf8 -c "{BOOT}" "{pkg}"', f"{tail} echo {DENY_LINE}"]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _link_dir(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError) as exc:
        reason = exc
    if sys.platform == "win32":  # a junction needs no special right
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    pytest.skip(f"cannot create a folder link here: {reason}")


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs a privilege on this machine")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    return h


@pytest.fixture
def project(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    p.mkdir()
    return p


# --- recognising what rge init wrote ---------------------------------------------------------------------------

def test_current_default_rule_file_is_listed() -> None:
    """A change to DEFAULT_POLICY_TEMPLATE must append its hash, or uninstall would keep fresh default files."""
    assert hashlib.sha256(DEFAULT_POLICY_TEMPLATE.encode("utf-8")).hexdigest() == DEFAULT_POLICY_SHA256[-1]


def test_history_fixtures_match_the_hash_list() -> None:
    hashes = [hashlib.sha256((HISTORY / f"default_rules_{c}.agsl").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
              for c in HISTORY_COMMITS]
    assert tuple(hashes) == DEFAULT_POLICY_SHA256


@pytest.mark.parametrize("commit", HISTORY_COMMITS)
def test_every_released_default_rule_file_is_recognised(commit: str) -> None:
    text = (HISTORY / f"default_rules_{commit}.agsl").read_bytes().decode("utf-8").replace("\r\n", "\n")
    for data in (text.encode("utf-8"), text.replace("\n", "\r\n").encode("utf-8"),
                 b"\xef\xbb\xbf" + text.encode("utf-8")):
        assert is_default_policy(data)
    assert not is_default_policy((text + EXTRA_RULE).encode("utf-8"))
    assert not is_default_policy(text.replace("RULE ", "RULE X", 1).encode("utf-8"))


@pytest.mark.parametrize("change", [
    lambda t: t + EXTRA_RULE,
    lambda t: t.replace("-> deny", "-> escalate", 1),
    lambda t: t.rstrip("\n"),
    lambda t: "",
])
def test_changed_rule_file_is_not_a_default(change) -> None:
    assert not is_default_policy(change(DEFAULT_POLICY_TEMPLATE).encode("utf-8"))


def test_non_utf8_rule_file_is_not_a_default() -> None:
    assert not is_default_policy(b"\xff\xfeR\x00U\x00")


def test_current_wrapper_is_recognised(project: Path) -> None:
    _init(project)
    data = (project / ".agents" / "rge_hook.cmd").read_bytes()
    assert is_rge_wrapper(data)
    assert is_rge_wrapper(data.rstrip(b"\r\n"))
    assert is_rge_wrapper(b"\xef\xbb\xbf" + data)


@pytest.mark.parametrize("form", [0, 1, 2])  # 8741db5/35dddef, 986dbe4, 63bbb21 onwards
@pytest.mark.parametrize("py,pkg", [
    ("C:\\Py 3\\python.exe", "C:\\Code\\rge\\src"),
    ("D:\\100%%\\python.exe", "C:\\"),
    ("\\\\server\\share\\python.exe", "\\\\server\\share\\site-packages"),
])
def test_every_released_wrapper_form_is_recognised(form: int, py: str, pkg: str) -> None:
    assert is_rge_wrapper(_wrapper(py, pkg, form))


@pytest.mark.parametrize("py", [
    "%~dp0..\\venv\\Scripts\\python.exe",  # Astra round 1: a portable launcher rge init cannot rebuild
    "..\\venv\\python.exe",
    "python.exe",
    "C:\\Users\\Jos\u00e9\\python.exe",  # rge init refuses non-ASCII paths
    "C:\\%PY%\\python.exe",  # a single % is a variable the installer never writes
    "C:\\a\rb\\python.exe",  # a lone CR (Hydrogen round 1)
])
@pytest.mark.parametrize("form", [0, 1, 2])
def test_wrapper_with_paths_rge_never_writes_is_kept(form: int, py: str) -> None:
    assert not is_rge_wrapper(_wrapper(py, "C:\\Code\\src", form))
    assert not is_rge_wrapper(_wrapper("C:\\Py\\python.exe", py, form))


@pytest.mark.parametrize("extra", ["del /q C:\\x\r\n", "rem my note\r\n"])
def test_changed_wrapper_is_not_recognised(project: Path, extra: str) -> None:
    _init(project)
    data = (project / ".agents" / "rge_hook.cmd").read_bytes()
    assert not is_rge_wrapper(data + extra.encode("ascii"))
    assert not is_rge_wrapper(extra.encode("ascii") + data)


# --- the round trip --------------------------------------------------------------------------------------------

def test_uninstall_removes_what_init_wrote_and_keeps_the_audit_log(project: Path, home: Path) -> None:
    _init(project)
    agents = project / ".agents"
    original_hooks = _hooks(project).read_bytes()
    (agents / "rge_audit.jsonl").write_text('{"verdict":"allow"}\n', encoding="utf-8")
    rc, out, err = _run(project, home)
    assert rc == 0, err
    assert sorted(p.name for p in agents.iterdir()) == ["rge_audit.jsonl"]
    assert (agents / "rge_audit.jsonl").read_text(encoding="utf-8") == '{"verdict":"allow"}\n'
    backups = list((home / ".rge" / "backups").iterdir())
    assert len(backups) == 1 and backups[0].name.endswith("-agy-hooks.json")
    assert backups[0].read_bytes() == original_hooks
    assert "Kept:" in out and "rge_audit.jsonl" in out
    assert "restart Antigravity completely" in out


def test_second_uninstall_finds_nothing_and_init_works_again(project: Path, home: Path) -> None:
    _init(project)
    assert _run(project, home)[0] == 0
    rc, out, _ = _run(project, home)
    assert rc == 0 and "No RGE hook entry" in out and "restart" not in out.lower()
    _init(project)
    assert (project / ".agents" / "rge.agsl").read_text(encoding="utf-8") == DEFAULT_POLICY_TEMPLATE


def test_uninstall_without_any_install(project: Path, home: Path) -> None:
    rc, out, err = _run(project, home)
    assert rc == 0 and "No RGE" in out and not err
    assert not (project / ".agents").exists() and not (home / ".rge").exists()


def test_missing_project_folder(tmp_path: Path, home: Path) -> None:
    rc, _, err = _run(tmp_path / "nope", home)
    assert rc == 1 and "not found" in err


def test_file_as_project_folder(tmp_path: Path, home: Path) -> None:
    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    rc, _, err = _run(f, home)
    assert rc == 1 and "not found" in err


def test_other_hook_entries_are_kept(project: Path, home: Path) -> None:
    _init(project)
    data = json.loads(_hooks(project).read_text(encoding="utf-8"))
    data["mine"] = {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "my.cmd"}]}]}
    _set_hooks(project, data)
    rc, out, err = _run(project, home)
    assert rc == 0, err
    assert json.loads(_hooks(project).read_text(encoding="utf-8")) == {"mine": data["mine"]}
    assert not (project / ".agents" / "rge_hook.cmd").exists()
    assert 'Removed the "rge" entry' in out


@pytest.mark.parametrize("keep_rge_key", [True, False])
@pytest.mark.parametrize("dry_run", [False, True])
def test_shared_wrapper_keeps_wrapper_and_rules(project: Path, home: Path, keep_rge_key: bool, dry_run: bool) -> None:
    """Both, round 1: another entry still runs rge_hook.cmd, so the rules must stay or every call is denied."""
    _init(project)
    agents = project / ".agents"
    data = json.loads(_hooks(project).read_text(encoding="utf-8"))
    data["copy"] = data["rge"]
    if not keep_rge_key:
        del data["rge"]
    _set_hooks(project, data)
    cmd_before, rules_before = (agents / "rge_hook.cmd").read_bytes(), (agents / "rge.agsl").read_bytes()
    rc, out, _ = _run(project, home, dry_run=dry_run)
    assert rc == 0
    assert (agents / "rge_hook.cmd").read_bytes() == cmd_before
    assert (agents / "rge.agsl").read_bytes() == rules_before
    assert "may still run RGE" in out
    assert list(json.loads(_hooks(project).read_text(encoding="utf-8"))) == (
        ["copy"] if not dry_run else list(data))
    if not dry_run:
        assert "RGE may stay active" in out and "blocks every tool call" not in out


def test_changed_rule_file_is_kept(project: Path, home: Path) -> None:
    _init(project)
    rules = project / ".agents" / "rge.agsl"
    rules.write_text(DEFAULT_POLICY_TEMPLATE + EXTRA_RULE, encoding="utf-8")
    before = rules.read_bytes()
    rc, out, _ = _run(project, home)
    assert rc == 0 and rules.read_bytes() == before
    assert "your rules" in out
    assert not _hooks(project).exists() and not (project / ".agents" / "rge_hook.cmd").exists()


def test_changed_wrapper_is_kept(project: Path, home: Path) -> None:
    _init(project)
    cmd = project / ".agents" / "rge_hook.cmd"
    cmd.write_bytes(cmd.read_bytes() + b"rem mine\r\n")
    rc, out, _ = _run(project, home)
    assert rc == 0 and cmd.exists() and "not a wrapper rge init writes" in out


def test_portable_wrapper_is_kept(project: Path, home: Path) -> None:
    _init(project)
    cmd = project / ".agents" / "rge_hook.cmd"
    cmd.write_bytes(_wrapper("%~dp0..\\venv\\Scripts\\python.exe", "C:\\Code\\src"))
    rc, _, _ = _run(project, home)
    assert rc == 0 and cmd.exists()


def test_rule_file_that_is_a_folder_is_kept(project: Path, home: Path) -> None:
    _init(project)
    rules = project / ".agents" / "rge.agsl"
    rules.unlink()
    rules.mkdir()
    rc, out, _ = _run(project, home)
    assert rc == 0 and rules.is_dir() and "not a regular file" in out


def test_old_install_is_removed(project: Path, home: Path) -> None:
    """A project set up by the first RGE (bare wrapper name in hooks.json, old wrapper, old default rules)."""
    agents = project / ".agents"
    agents.mkdir()
    (agents / "hooks.json").write_text(json.dumps({"rge": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "rge_hook.cmd", "timeout": 30}]}]}}, indent=2) + "\n", encoding="utf-8")
    (agents / "rge_hook.cmd").write_bytes(_wrapper("C:\\py\\python.exe", "C:\\x\\src", form=0))
    (agents / "rge.agsl").write_bytes((HISTORY / "default_rules_8741db5.agsl").read_bytes())
    rc, _, err = _run(project, home)
    assert rc == 0, err
    assert list(agents.iterdir()) == []


def test_orphan_files_without_hook_entry(project: Path, home: Path) -> None:
    _init(project)
    _hooks(project).unlink()
    rc, out, _ = _run(project, home)
    assert rc == 0 and list((project / ".agents").iterdir()) == []
    assert "No hook entry was registered" in out


def test_hook_entry_removed_with_both_files_kept(project: Path, home: Path) -> None:
    _init(project)
    agents = project / ".agents"
    (agents / "rge_hook.cmd").write_bytes((agents / "rge_hook.cmd").read_bytes() + b"rem mine\r\n")
    (agents / "rge.agsl").write_text(EXTRA_RULE, encoding="utf-8")
    rc, out, _ = _run(project, home)
    assert rc == 0 and not _hooks(project).exists()
    assert "restart Antigravity completely" in out


def test_hooks_json_without_rge_entry_is_left_alone(project: Path, home: Path) -> None:
    agents = project / ".agents"
    agents.mkdir()
    (agents / "hooks.json").write_text('{"mine": {}}', encoding="utf-8")
    rc, out, _ = _run(project, home)
    assert rc == 0 and (agents / "hooks.json").read_text(encoding="utf-8") == '{"mine": {}}'
    assert not (home / ".rge").exists()


def test_bom_hooks_json_is_accepted(project: Path, home: Path) -> None:
    _init(project)
    hooks = _hooks(project)
    hooks.write_bytes(b"\xef\xbb\xbf" + hooks.read_bytes())
    rc, _, err = _run(project, home)
    assert rc == 0, err
    assert not hooks.exists()


def test_tuned_timeout_is_still_rge(project: Path, home: Path) -> None:
    _init(project)
    entry = _rge_entry(project)
    entry["PreToolUse"][0]["hooks"][0]["timeout"] = 60
    _set_hooks(project, {"rge": entry})
    assert _run(project, home)[0] == 0 and not _hooks(project).exists()


# --- refusing to change anything ----------------------------------------------------------------------------------

def _assert_unchanged(project: Path, home: Path, before: dict[str, bytes], dry_run: bool = False) -> str:
    rc, _, err = _run(project, home, dry_run=dry_run)
    assert rc == 1 and "Nothing was changed" in err, err
    assert _snapshot(project / ".agents") == before
    assert not (home / ".rge").exists()
    return err


@pytest.mark.parametrize("content", [
    b"{not json",
    b'{"rge": {}, "rge": {}}',
    b"[1, 2]",
    b'{"rge": NaN}',
    b"\xff\xfe{\x00}\x00",
    b"",
    b"  \n",
])
@pytest.mark.parametrize("dry_run", [False, True])
def test_unsafe_hooks_json_changes_nothing(project: Path, home: Path, content: bytes, dry_run: bool) -> None:
    _init(project)
    _hooks(project).write_bytes(content)
    _assert_unchanged(project, home, _snapshot(project / ".agents"), dry_run)


def test_non_finite_number_changes_nothing(project: Path, home: Path) -> None:
    """Both, round 1: 1e400 parsed to inf would be written back as Infinity (not JSON)."""
    _init(project)
    data = json.loads(_hooks(project).read_text(encoding="utf-8"))
    raw = json.dumps(data)[:-1] + ', "mine": {"x": 1e400}}'
    _hooks(project).write_text(raw, encoding="utf-8")
    _assert_unchanged(project, home, _snapshot(project / ".agents"))


@pytest.mark.parametrize("mutate", [
    lambda e: {"foo": 1},  # an unrelated configuration named "rge"
    lambda e: {},
    lambda e: {"PreToolUse": []},
    lambda e: {**e, "PostToolUse": e["PreToolUse"]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": []}]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": e["PreToolUse"][0]["hooks"] + [
        {"type": "command", "command": "my.cmd"}]}]},  # Astra round 1: a user command in the RGE group
    lambda e: {"PreToolUse": e["PreToolUse"] + [{"matcher": "*", "hooks": [{"type": "command", "command": "my.cmd"}]}]},
    lambda e: {"PreToolUse": [{"matcher": "Bash", "hooks": e["PreToolUse"][0]["hooks"]}]},
    lambda e: {"PreToolUse": [{**e["PreToolUse"][0], "extra": 1}]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": [{**e["PreToolUse"][0]["hooks"][0], "env": {}}]}]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": [{**e["PreToolUse"][0]["hooks"][0], "command": "x.cmd"}]}]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": [
        {**e["PreToolUse"][0]["hooks"][0], "command": "\"C:\\x\\.agents\\rge_hook.cmd\" --other"}]}]},
    lambda e: {"PreToolUse": [{"matcher": "*", "hooks": [{**e["PreToolUse"][0]["hooks"][0], "timeout": "30"}]}]},
    lambda e: "rge",
])
def test_rge_entry_not_written_by_rge_changes_nothing(project: Path, home: Path, mutate) -> None:
    _init(project)
    entry = mutate(_rge_entry(project))
    _set_hooks(project, {"rge": entry})
    err = _assert_unchanged(project, home, _snapshot(project / ".agents"))
    assert "edit" in err and "by hand" in err


def test_hooks_json_folder_changes_nothing(project: Path, home: Path) -> None:
    _init(project)
    _hooks(project).unlink()
    _hooks(project).mkdir()
    rc, _, err = _run(project, home)
    assert rc == 1 and "Nothing was changed" in err
    assert (project / ".agents" / "rge_hook.cmd").exists() and (project / ".agents" / "rge.agsl").exists()


def test_agents_that_is_a_file(project: Path, home: Path) -> None:
    (project / ".agents").write_text("x", encoding="utf-8")
    rc, _, err = _run(project, home)
    assert rc == 1 and "not a folder" in err and (project / ".agents").read_text(encoding="utf-8") == "x"


@pytest.mark.parametrize("which", [".agents", "hooks.json"])
def test_inspection_error_changes_nothing(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch,
                                          which: str) -> None:
    """Both, round 1: os.path.lexists turns a permission error into "absent"; that must stop the uninstall."""
    _init(project)
    before = _snapshot(project / ".agents")
    real_lstat = os.lstat

    def lstat(path, *a, **k):
        if os.path.basename(os.fspath(path)) == which:
            raise PermissionError("access denied")
        return real_lstat(path, *a, **k)
    monkeypatch.setattr(os, "lstat", lstat)
    rc, _, err = _run(project, home)
    monkeypatch.undo()
    assert rc == 1 and "access denied" in err and "Nothing was changed" in err
    assert _snapshot(project / ".agents") == before


def test_unreadable_hooks_json_changes_nothing(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init(project)
    before = _snapshot(project / ".agents")
    real = Path.read_bytes

    def read_bytes(self: Path):
        if self.name == "hooks.json":
            raise PermissionError("locked")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    rc, _, err = _run(project, home)
    monkeypatch.undo()
    assert rc == 1 and "Nothing was changed" in err and _snapshot(project / ".agents") == before


@pytest.mark.parametrize("name", ["rge_hook.cmd", "rge.agsl"])
def test_unreadable_wrapper_or_rules_is_kept(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch,
                                             name: str) -> None:
    _init(project)
    real = Path.read_bytes

    def read_bytes(self: Path):
        if self.name == name:
            raise PermissionError("locked")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    rc, out, _ = _run(project, home)
    monkeypatch.undo()
    assert rc == 0 and (project / ".agents" / name).exists() and "cannot be read" in out
    assert not _hooks(project).exists()


@pytest.mark.parametrize("extra_entry", [False, True])
def test_failed_hooks_change_keeps_everything(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch,
                                              extra_entry: bool) -> None:
    _init(project)
    agents = project / ".agents"
    if extra_entry:
        _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    before = _snapshot(agents)
    real_replace, real_unlink = os.replace, Path.unlink

    def boom(*a, **k):
        raise OSError("disk full")

    def unlink(self: Path, *a, **k):
        if self.name == "hooks.json":
            raise PermissionError("disk full")
        return real_unlink(self, *a, **k)
    monkeypatch.setattr(os, "replace", boom)
    monkeypatch.setattr(Path, "unlink", unlink)
    rc, _, err = _run(project, home)
    monkeypatch.setattr(os, "replace", real_replace)
    monkeypatch.setattr(Path, "unlink", real_unlink)
    assert rc == 1 and "disk full" in err and "not changed" in err
    assert _snapshot(agents) == before


class _FailingFile:
    def __init__(self, f):
        self._f = f

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._f.close()
        return False

    def write(self, data):
        self._f.write(data[:3])
        raise OSError("write failed")

    def close(self):
        self._f.close()


@pytest.mark.parametrize("target", ["staging", "backup"])
def test_failed_staging_or_backup_write_leaves_no_partial_file(project: Path, home: Path,
                                                               monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    """Astra round 1: a write failure must not leave a .rge-tmp file or a partial backup behind."""
    _init(project)
    agents = project / ".agents"
    _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    before = _snapshot(agents)
    real_open = open

    def fake_open(path, mode="r", *a, **k):
        name = os.path.basename(os.fspath(path))
        hit = (".rge-tmp-" in name) if target == "staging" else name.endswith("-agy-hooks.json")
        f = real_open(path, mode, *a, **k)
        return _FailingFile(f) if hit and "x" in mode else f
    monkeypatch.setattr(cc_install, "open", fake_open, raising=False)
    rc, _, err = _run(project, home)
    monkeypatch.undo()
    assert rc == 1 and "write failed" in err
    assert _snapshot(agents) == before
    backups = home / ".rge" / "backups"
    assert not backups.exists() or (target == "staging" and len(list(backups.iterdir())) == 1) or \
        list(backups.iterdir()) == []


@pytest.mark.parametrize("extra_entry", [False, True])
def test_hooks_json_changed_during_backup_is_kept(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch,
                                                  extra_entry: bool) -> None:
    """Astra round 1: an edit made while the backup is written must survive (checked again before the change)."""
    _init(project)
    if extra_entry:
        _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    hooks = _hooks(project)
    real = cc_install.save_backup

    def backup_then_edit(*a, **k):
        b = real(*a, **k)
        hooks.write_bytes(hooks.read_bytes() + b" ")
        return b
    monkeypatch.setattr(cc_install, "save_backup", backup_then_edit)
    expected = hooks.read_bytes() + b" "
    rc, _, err = _run(project, home)
    assert rc == 1 and "changed while RGE was editing it" in err
    assert hooks.read_bytes() == expected
    assert (project / ".agents" / "rge_hook.cmd").exists() and (project / ".agents" / "rge.agsl").exists()


@pytest.mark.parametrize("start_with_hooks", [False, True])
def test_hook_registered_after_planning_keeps_files(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch,
                                                    start_with_hooks: bool) -> None:
    """Astra round 1: hooks.json is read again before the wrapper and rules go, also when it was absent at first."""
    _init(project)
    agents = project / ".agents"
    entry = _rge_entry(project)
    if start_with_hooks:
        _set_hooks(project, {"mine": {}})
    else:
        _hooks(project).unlink()
    real = agy_install.is_default_policy

    def plan_then_register(data: bytes) -> bool:
        ok = real(data)
        _set_hooks(project, {"mine": {}, "later": entry})  # another program registers the hook meanwhile
        return ok
    monkeypatch.setattr(agy_install, "is_default_policy", plan_then_register)
    rc, out, err = _run(project, home)
    assert rc == 1 and "not finished" in err
    assert (agents / "rge_hook.cmd").exists() and (agents / "rge.agsl").exists()


def test_wrapper_changed_meanwhile_is_kept(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init(project)
    cmd = project / ".agents" / "rge_hook.cmd"
    real = agy_install.is_rge_wrapper

    def recognise_then_edit(data: bytes) -> bool:
        ok = real(data)
        cmd.write_bytes(data + b"rem edited\r\n")
        return ok
    monkeypatch.setattr(agy_install, "is_rge_wrapper", recognise_then_edit)
    rc, out, _ = _run(project, home)
    assert cmd.exists() and "changed while RGE was running" in out


def test_rules_changed_meanwhile_are_kept(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init(project)
    rules = project / ".agents" / "rge.agsl"
    real = agy_install.is_default_policy

    def recognise_then_edit(data: bytes) -> bool:
        ok = real(data)
        rules.write_bytes(data + EXTRA_RULE.encode("utf-8"))
        return ok
    monkeypatch.setattr(agy_install, "is_default_policy", recognise_then_edit)
    rc, out, _ = _run(project, home)
    assert rules.exists() and "changed while RGE was running" in out


def test_failed_wrapper_delete_is_reported(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init(project)
    real_unlink = Path.unlink

    def unlink(self: Path, *a, **k):
        if self.name == "rge_hook.cmd":
            raise PermissionError("locked")
        return real_unlink(self, *a, **k)
    monkeypatch.setattr(Path, "unlink", unlink)
    rc, _, err = _run(project, home)
    monkeypatch.undo()
    assert rc == 1 and "could not delete" in err and "locked" in err
    assert not _hooks(project).exists()


# --- links ------------------------------------------------------------------------------------------------------

def test_linked_agents_folder_is_refused(project: Path, home: Path, tmp_path: Path) -> None:
    """Both, round 1: a junction or folder link at .agents must not let uninstall act on the shared folder."""
    shared_proj = tmp_path / "shared_proj"
    shared_proj.mkdir()
    _init(shared_proj)
    shared = shared_proj / ".agents"
    before = _snapshot(shared)
    _link_dir(project / ".agents", shared)
    for dry_run in (True, False):
        rc, _, err = _run(project, home, dry_run=dry_run)
        assert rc == 1 and "link or junction" in err and "Nothing was changed" in err
    assert _snapshot(shared) == before and not (home / ".rge").exists()


def test_linked_hooks_json_is_refused(project: Path, home: Path, tmp_path: Path) -> None:
    _init(project)
    shared = tmp_path / "shared_hooks.json"
    shared.write_bytes(_hooks(project).read_bytes())
    _hooks(project).unlink()
    _symlink_or_skip(_hooks(project), shared)
    before = shared.read_bytes()
    rc, _, err = _run(project, home)
    assert rc == 1 and "Nothing was changed" in err
    assert shared.read_bytes() == before and os.path.islink(_hooks(project))
    assert (project / ".agents" / "rge_hook.cmd").exists() and not (home / ".rge").exists()


@pytest.mark.parametrize("name", ["rge.agsl", "rge_hook.cmd"])
def test_linked_wrapper_or_rules_is_kept(project: Path, home: Path, tmp_path: Path, name: str) -> None:
    _init(project)
    f = project / ".agents" / name
    shared = tmp_path / ("shared_" + name)
    shared.write_bytes(f.read_bytes())
    f.unlink()
    _symlink_or_skip(f, shared)
    rc, out, _ = _run(project, home)
    assert rc == 0 and os.path.islink(f) and shared.exists() and "a link" in out


# --- dry run and the command line ----------------------------------------------------------------------------------

def test_dry_run_changes_nothing(project: Path, home: Path) -> None:
    _init(project)
    agents = project / ".agents"
    (agents / "rge.agsl").write_text(EXTRA_RULE, encoding="utf-8")
    (agents / "rge_audit.jsonl").write_text("{}\n", encoding="utf-8")
    before = _snapshot(agents)
    rc, out, _ = _run(project, home, dry_run=True)
    assert rc == 0 and _snapshot(agents) == before and not (home / ".rge").exists()
    assert "Would delete" in out and "hooks.json" in out and "rge_hook.cmd" in out
    assert "Would keep:" in out and "your rules" in out and "the old audit log" in out


def test_cli_uninstall(project: Path, home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _init(project)
    assert cli_main(["uninstall", str(project), "--home", str(home), "--dry-run"]) == 0
    assert _hooks(project).exists()
    assert cli_main(["uninstall", str(project), "--home", str(home)]) == 0
    assert not _hooks(project).exists()
    assert "Deleted" in capsys.readouterr().out


def test_init_notes_name_the_uninstall_command() -> None:
    assert any("rge uninstall" in n for n in NOTES)


# --- round 3 (Astra round 2) ---------------------------------------------------------------------------------------

def test_drive_root_command_is_rge() -> None:
    entry = {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": '"D:\\.agents\\rge_hook.cmd"', "timeout": 30}]}]}
    assert agy_install._is_rge_entry(entry)


@pytest.mark.parametrize("command", [
    "rge_hook",  # Windows finds rge_hook.cmd by itself
    "C:\\proj\\.agents\\RGE_HO~1.CMD",  # the 8.3 short name
    "python -m rge hook",  # RGE itself, which needs rge.agsl
    "rge.exe hook",
    "python -mrge hook",  # Astra round 3
    "python -m rge.cli hook",  # Astra and Hydrogen round 3
    "C:\\py\\python.exe -I -c \"import sys;from rge.cli import main;sys.exit(main(['hook']))\"",
])
def test_other_entry_that_may_run_rge_keeps_both(project: Path, home: Path, command: str) -> None:
    _init(project)
    agents = project / ".agents"
    _set_hooks(project, {"rge": _rge_entry(project),
                         "mine": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}]}})
    rc, out, _ = _run(project, home)
    assert rc == 0 and (agents / "rge_hook.cmd").exists() and (agents / "rge.agsl").exists()
    assert "RGE may stay active" in out


@pytest.mark.parametrize("name", ["merge.cmd", "C:\\tools\\forge\\x.cmd", "rgex.cmd"])
def test_names_that_only_contain_rge_do_not_count(project: Path, home: Path, name: str) -> None:
    _init(project)
    _set_hooks(project, {"rge": _rge_entry(project),
                         "mine": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": name}]}]}})
    rc, _, _ = _run(project, home)
    assert rc == 0 and not (project / ".agents" / "rge_hook.cmd").exists()


@pytest.mark.parametrize("spelling", ["rge_hook\\u002ecmd", "\\u0072ge_hook.cmd", "RGE_HOOK.CMD"])
def test_escaped_name_registered_after_planning_keeps_files(project: Path, home: Path,
                                                            monkeypatch: pytest.MonkeyPatch, spelling: str) -> None:
    """Astra round 2: the final check reads the decoded JSON, so an escaped spelling of the wrapper still counts."""
    _init(project)
    agents = project / ".agents"
    _hooks(project).unlink()
    real = agy_install.is_default_policy

    def plan_then_register(data: bytes) -> bool:
        ok = real(data)
        _hooks(project).write_text('{"later": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", '
                                   f'"command": "{spelling}"}}]}}]}}}}', encoding="utf-8")
        return ok
    monkeypatch.setattr(agy_install, "is_default_policy", plan_then_register)
    rc, _, err = _run(project, home)
    assert rc == 1 and "not finished" in err
    assert (agents / "rge_hook.cmd").exists() and (agents / "rge.agsl").exists()


@pytest.mark.parametrize("extra_entry", [False, True])
def test_agents_swapped_for_a_junction_during_backup(project: Path, home: Path, tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch, extra_entry: bool) -> None:
    """Astra round 2: .agents replaced by a link to a folder with identical files while the backup is written; the
    shared folder must not be changed (byte comparison alone cannot see this)."""
    _init(project)
    if extra_entry:
        _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    agents = project / ".agents"
    shared = tmp_path / "shared_agents"
    shared.mkdir()
    for name, data in _snapshot(agents).items():
        (shared / name).write_bytes(data)
    before = _snapshot(shared)
    real = cc_install.save_backup

    def backup_then_swap(*a, **k):
        b = real(*a, **k)
        os.rename(agents, tmp_path / "moved_agents")
        _link_dir(agents, shared)
        return b
    monkeypatch.setattr(cc_install, "save_backup", backup_then_swap)
    rc, _, err = _run(project, home)
    assert rc == 1 and "changed while RGE was editing it" in err
    assert _snapshot(shared) == before


class _BrokenOut(io.StringIO):
    def write(self, s: str) -> int:
        if s.startswith("Deleted") or s.startswith("Removed"):
            raise OSError("stdout closed")
        return super().write(s)


def test_output_failure_is_not_reported_as_unchanged(project: Path, home: Path) -> None:
    """Astra round 2: a failed success message must not turn into "The project was not changed"."""
    _init(project)
    err = io.StringIO()
    with pytest.raises(OSError, match="stdout closed"):
        uninstall(project_dir=project, home=str(home), stdout=_BrokenOut(), stderr=err)
    assert not _hooks(project).exists()
    assert "not changed" not in err.getvalue()


# --- round 4 (Astra round 3) ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("command,ok", [
    ('"D:\\.agents\\rge_hook.cmd"', True),
    ('"D:\\project\\.agents\\rge_hook.cmd"', True),
    ('"\\\\server\\share\\proj\\.agents\\rge_hook.cmd"', True),
    ('"D:custom\\.agents\\rge_hook.cmd"', False),  # drive-relative: rge init never writes it
    ('"D:.agents\\rge_hook.cmd"', False),
])
def test_command_must_be_absolute(command: str, ok: bool) -> None:
    entry = {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 30}]}]}
    assert agy_install._is_rge_entry(entry) is ok


def test_unrelated_rge_folder_is_reported_as_possible_not_confirmed(project: Path, home: Path) -> None:
    _init(project)
    _set_hooks(project, {"rge": _rge_entry(project), "lint": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "C:\\rge\\tools\\lint.cmd"}]}]}})
    rc, out, _ = _run(project, home)
    assert rc == 0 and (project / ".agents" / "rge.agsl").exists()
    assert "RGE may stay active" in out and '"lint"' in out
    assert "rge_hook.cmd and rge.agsl were kept only for that entry and are unchanged files" in out
    assert "if that entry does not run RGE" in out and "restart Antigravity completely" in out
    assert "RGE stays active" not in out


def test_agents_swap_during_backup_never_stages_through_it(project: Path, home: Path, tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """Astra round 3: after the backup, the identity check runs before any staging file is created."""
    _init(project)
    _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    agents = project / ".agents"
    shared = tmp_path / "shared_agents"
    shared.mkdir()
    for name, data in _snapshot(agents).items():
        (shared / name).write_bytes(data)
    real_backup, real_open = cc_install.save_backup, open
    staged: list[str] = []

    def backup_then_swap(*a, **k):
        b = real_backup(*a, **k)
        os.rename(agents, tmp_path / "moved_agents")
        _link_dir(agents, shared)
        return b

    def recording_open(path, mode="r", *a, **k):
        if ".rge-tmp-" in os.path.basename(os.fspath(path)):
            staged.append(os.fspath(path))
        return real_open(path, mode, *a, **k)
    monkeypatch.setattr(cc_install, "save_backup", backup_then_swap)
    monkeypatch.setattr(cc_install, "open", recording_open, raising=False)
    rc, _, err = _run(project, home)
    assert rc == 1 and "changed while RGE was editing it" in err
    assert staged == []


@pytest.mark.parametrize("extra_entry", [False, True])
def test_agents_removed_during_backup_is_not_recreated(project: Path, home: Path, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch, extra_entry: bool) -> None:
    _init(project)
    if extra_entry:
        _set_hooks(project, {"rge": _rge_entry(project), "mine": {}})
    agents = project / ".agents"
    real = cc_install.save_backup

    def backup_then_move(*a, **k):
        b = real(*a, **k)
        os.rename(agents, tmp_path / "moved_agents")
        return b
    monkeypatch.setattr(cc_install, "save_backup", backup_then_move)
    rc, _, err = _run(project, home)
    assert rc == 1 and "changed while RGE was editing it" in err
    assert not agents.exists()


# --- round 5 (Astra round 4) ---------------------------------------------------------------------------------------

def test_possible_reference_never_advises_deleting_changed_files(project: Path, home: Path) -> None:
    """Astra round 4: with an unrelated entry under a folder named rge, a changed wrapper and changed rules are kept
    for their own reasons, and the output must not suggest deleting them; the restart reminder still appears."""
    _init(project)
    agents = project / ".agents"
    cmd, rules = agents / "rge_hook.cmd", agents / "rge.agsl"
    cmd.write_bytes(cmd.read_bytes() + b"rem mine\r\n")
    rules.write_text(DEFAULT_POLICY_TEMPLATE + EXTRA_RULE, encoding="utf-8")
    cmd_before, rules_before = cmd.read_bytes(), rules.read_bytes()
    _set_hooks(project, {"rge": _rge_entry(project), "lint": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "C:\\rge\\tools\\lint.cmd"}]}]}})
    rc, out, _ = _run(project, home)
    assert rc == 0 and cmd.read_bytes() == cmd_before and rules.read_bytes() == rules_before
    assert "RGE may stay active" in out and '"lint"' in out
    assert "delete" not in out.lower()  # Astra round 5: not in the Kept lines either
    assert "restart Antigravity completely" in out


def test_two_suspect_entries_use_plural_wording(project: Path, home: Path) -> None:
    _init(project)
    other = {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "rge hook"}]}]}
    _set_hooks(project, {"rge": _rge_entry(project), "a": other, "b": other})
    rc, out, _ = _run(project, home)
    assert rc == 0 and 'entries "a", "b" mention rge_hook.cmd' in out and "those entries" in out
    assert "delete them yourself if none of those entries runs RGE." in out  # Astra round 5: no double negative
    assert "does not run RGE" not in out
