"""Item 27: what the release test found in setup, removal, the command line, rule file errors and times."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import rge
from rge.agsl.parser import AGSLParseError, AGSLSemanticError, parse_policy
from rge.agy.hook import main as agy_main
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.agy.install import install as agy_install
from rge.cc import install as ci
from rge.cc.hook import main as cc_main
from rge.cli import main as cli
from rge.shared import logfiles
from rge.shared.logfiles import append_record

SRC = str(Path(rge.__file__).resolve().parent.parent)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    home, proj = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    proj.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.chdir(proj)
    return {"home": home, "proj": proj}


def run(fn: Any, box: dict[str, Path], **kw: Any) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    kw.setdefault("project_dir", str(box["proj"]))
    if fn is ci.install:
        kw.setdefault("self_test", False)
    return fn(home=str(box["home"]), out=out, err=err, **kw), out.getvalue(), err.getvalue()


def init(proj: Path | str, force: bool = False, home: Path | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    return agy_install(proj, force=force, stdout=out, stderr=err, home=str(home) if home else None), out.getvalue(), err.getvalue()


# --- Antigravity setup (T2) ------------------------------------------------------------------------------------------------

def test_init_refuses_a_mistyped_folder(box: Any) -> None:
    rc, _, err = init(box["proj"] / "projct")
    assert rc == 1 and "project folder not found" in err and not (box["proj"] / "projct").exists()


def test_init_on_a_file_says_so(box: Any) -> None:
    f = box["proj"] / "a.txt"
    f.write_text("hello")
    rc, _, err = init(f)
    assert rc == 1 and "project folder not found" in err and "WinError" not in err and f.read_text() == "hello"
    (box["proj"] / ".agents").write_text("x")
    rc, _, err = init(box["proj"])
    assert rc == 1 and ".agents is not a folder" in err and "WinError" not in err


def test_init_accepts_a_bom(box: Any) -> None:
    a = box["proj"] / ".agents"
    a.mkdir()
    (a / "hooks.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({"mine": {"PreToolUse": []}}).encode())
    rc, _, err = init(box["proj"], force=True, home=box["home"])
    data = json.loads((a / "hooks.json").read_text(encoding="utf-8"))
    assert rc == 0, err
    assert list(data) == ["mine", "rge"]


def test_init_force_saves_what_it_changes(box: Any) -> None:
    a = box["proj"] / ".agents"
    a.mkdir()
    own = json.dumps({"rge": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "mine.cmd"}]}]}}).encode()
    (a / "hooks.json").write_bytes(own)
    (a / "rge_hook.cmd").write_bytes(b"echo mine\r\n")
    rc, out, _ = init(box["proj"], force=True, home=box["home"])
    saved = {p.name.split("-", 1)[1]: p.read_bytes() for p in (box["home"] / ".rge" / "backups").iterdir()}
    assert rc == 0 and sorted(saved.values()) == sorted([own, b"echo mine\r\n"]) and "saved as" in out
    init(box["proj"], force=True, home=box["home"])  # nothing of the user's changes: no further backups
    assert len(list((box["home"] / ".rge" / "backups").iterdir())) == 2


def test_init_notes_match_the_rule_file(box: Any) -> None:
    assert "DENY-PROTECTED-WRITE" in init(box["proj"])[1]
    (box["proj"] / ".agents" / "rge.agsl").write_text("RULE A : EVERYONE can read_file ON ANY -> allow ;", encoding="utf-8")
    out = init(box["proj"], force=True, home=box["home"])[1]
    assert "the default rules block it and name DENY-PROTECTED-WRITE" not in out


# --- Claude Code setup (T3, T8) ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("folder", [".", "sub", "abs"])
def test_no_false_link_note(box: Any, folder: str) -> None:
    (box["proj"] / "sub").mkdir()
    p = str(box["proj"]) if folder == "abs" else folder
    rc, out, _ = run(ci.install, box, project_dir=p)
    assert rc == 0 and "is a link" not in out


@pytest.mark.parametrize("scope", ["local", "project", "user"])
def test_a_new_install_blocks(box: Any, scope: str) -> None:
    rc, out, _ = run(ci.install, box, scope=scope)
    assert rc == 0 and "(enforce)" in out and "blocks the call" in out and "--log-only" in out
    data = json.loads(ci.settings_path(scope, str(box["proj"]), str(box["home"])).read_text(encoding="utf-8"))
    (h,) = data["hooks"]["PreToolUse"][0]["hooks"]
    payload = {"cwd": str(box["proj"]), "tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json", "content": "{}"}}
    r = subprocess.run([h["command"], *h["args"]], input=json.dumps(payload).encode(), capture_output=True, timeout=60)
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_uninstall_forgets_log_only(box: Any) -> None:
    run(ci.install, box, mode="log-only")
    run(ci.uninstall, box)
    assert "(enforce)" in run(ci.install, box)[1]


def test_a_repeat_keeps_log_only_and_says_so(box: Any) -> None:
    run(ci.install, box, mode="log-only")
    out = run(ci.install, box)[1]
    assert "already installed" in out and "nothing is blocked (log-only; `--enforce` turns blocking on)" in out


def test_dry_run_names_the_mode(box: Any) -> None:
    assert "enforce" in run(ci.install, box, dry_run=True)[1].splitlines()[0]
    assert "log-only" in run(ci.install, box, dry_run=True, mode="log-only")[1].splitlines()[0]


def test_help_and_rules_name_the_default(capsys: pytest.CaptureFixture[str]) -> None:
    cli(["cc", "install", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "block and ask (the default)" in text and "never block or ask" in text
    assert "never enforced" not in ci._bundled_text()


def test_log_only_says_what_still_enforces(box: Any) -> None:
    run(ci.install, box, scope="user", mode="enforce")
    rc, out, _ = run(ci.install, box, mode="log-only")
    assert rc == 0 and "nothing is blocked" not in out
    assert "still enforces" in out and "--scope user" in out


def test_log_only_for_the_user_scope_names_a_local_entry_that_enforces(box: Any) -> None:
    run(ci.install, box)
    out = run(ci.install, box, scope="user", mode="log-only")[1]
    assert "nothing is blocked" not in out and "still enforces" in out and "settings.local.json" in out


def test_the_home_folder_as_project_is_listed_once(box: Any) -> None:
    box = dict(box, proj=box["home"])
    out = run(ci.install, box, scope="user")[1]
    assert "also registered" not in out
    out = run(ci.uninstall, box)[1]
    assert out.count("still registered") == 1 and "--scope user" in out
    out = run(ci.status, box)[1]
    assert out.count("settings.json") == 1 and "user" in out
    assert "still registered" not in run(ci.uninstall, box, scope="user")[1]


def test_the_hook_command_answers_like_a_new_install(box: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    payload = {"cwd": str(box["proj"]), "tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json", "content": "{}"}}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert cli(["cc", "hook"]) == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_validate_on_a_folder(box: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli(["validate", str(box["proj"])]) == 1
    err = capsys.readouterr().err
    assert "is a folder" in err and "Errno" not in err


@pytest.mark.parametrize("scope", ["user", "project"])
def test_switch_back_names_the_scope(box: Any, scope: str) -> None:
    out = run(ci.install, box, scope=scope, mode="enforce")[1]
    folder = "" if scope == "user" else f' "{box["proj"]}"'
    assert f"`rge cc install{folder} --log-only --scope {scope}`" in out


@pytest.mark.parametrize("given", ["abs", "."])
def test_advice_works_from_any_folder(box: Any, given: str) -> None:
    kw = {"project_dir": "."} if given == "." else {}
    here = f'"{box["proj"]}"'
    assert f"`rge cc install {here} --log-only`" in run(ci.install, box, **kw)[1]
    run(ci.install, box, scope="project")
    out = run(ci.install, box, mode="log-only", **kw)[1]
    assert f"`rge cc install {here} --log-only --scope project`" in out
    assert f"`rge cc uninstall {here}`" in run(ci.uninstall, box, scope="user", **kw)[1]
    assert f"`rge cc uninstall {here} --scope project`" in run(ci.uninstall, box, **kw)[1]


def test_install_names_the_rule_file_that_is_there(box: Any) -> None:
    assert "if you create one" in run(ci.install, box)[1]
    own = box["proj"] / ".claude" / "rge.agsl"
    own.write_text(ci._bundled_text(), encoding="utf-8")
    for mode in ("enforce", "log-only"):
        out = run(ci.install, box, mode=mode)[1]
        assert "if you create one" not in out and f"Rules: {own}" in out
    assert "if you create one" in run(ci.install, box, scope="user")[1]


@pytest.mark.parametrize("both", [False, True])
def test_uninstall_names_what_remains(box: Any, both: bool) -> None:
    run(ci.install, box, scope="user", mode="enforce")
    if both:
        run(ci.install, box)
    rc, out, _ = run(ci.uninstall, box)
    assert rc == 0 and "still registered" in out and "--scope user" in out
    assert "still registered" not in run(ci.uninstall, box, scope="user")[1]


def test_failed_uninstall_does_not_say_kept(box: Any) -> None:
    run(ci.install, box)
    (box["proj"] / ".claude" / "settings.local.json").write_text("{ broken")
    rc, out, err = run(ci.uninstall, box)
    assert rc == 1 and "Kept: logs" not in out and "Nothing was changed" in err


def test_disabled_hooks_are_reported(box: Any) -> None:
    (box["home"] / ".claude").mkdir()
    (box["home"] / ".claude" / "settings.json").write_text('{"disableAllHooks": true}')
    assert "disableAllHooks" in run(ci.install, box, mode="enforce")[1]
    assert "disableAllHooks" in run(ci.status, box)[1]
    (box["proj"] / ".claude" / "settings.json").write_text('{"disableAllHooks": false}')  # the project wins
    assert "disableAllHooks" not in run(ci.status, box)[1]


def test_claude_config_dir_is_the_user_scope(box: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other = tmp_path / "claude-work"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))
    assert run(ci.install, box, scope="user", mode="enforce")[0] == 0
    assert (other / "settings.json").is_file() and not (box["home"] / ".claude" / "settings.json").exists()
    assert str(other) in run(ci.status, box)[1]
    out = io.StringIO()
    payload = {"cwd": str(box["proj"]), "tool_name": "Write", "tool_input": {"file_path": str(other / "settings.json")}}
    cc_main(io.StringIO(json.dumps(payload)), out, io.StringIO(), environ={"CLAUDE_CONFIG_DIR": str(other)}, home=str(box["home"]),
            log_dir=str(tmp_path / "logs"), mode="enforce")
    assert '"deny"' in out.getvalue()


@pytest.mark.parametrize("fn", [ci.status, ci.uninstall])
def test_a_mistyped_folder_is_an_error(box: Any, fn: Any) -> None:
    rc, _, err = run(fn, box, project_dir=str(box["proj"] / "typo"))
    assert rc == 1 and "project folder not found" in err


def test_status_on_an_unreadable_file(box: Any) -> None:
    (box["proj"] / ".claude").mkdir()
    (box["proj"] / ".claude" / "settings.json").write_text("{ broken")
    out = run(ci.status, box)[1]
    assert "cannot read" in out and "No RGE hook is registered for this project or user." not in out


def test_status_shows_this_projects_last_call(box: Any, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    logs = box["home"] / ".rge" / "logs" / "claude-code"
    now = datetime.now().astimezone()
    append_record(logs, {"time": now.isoformat(), "session_root": str(other)}, now)
    out = run(ci.status, box)[1]
    assert "No call from this project" in out
    append_record(logs, {"time": now.isoformat(), "session_root": str(box["proj"]).upper()}, now)
    out = run(ci.status, box)[1]
    assert "Last logged call from this project: " + now.strftime("%Y-%m-%d %H:%M") in out


def test_locked_file_message(box: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    run(ci.install, box)

    def locked(*_: Any) -> None:
        raise PermissionError(13, "Access is denied", "x.rge-tmp-1")
    monkeypatch.setattr(ci.os, "replace", locked)
    rc, _, err = run(ci.uninstall, box)
    assert rc == 1 and "read-only or open in another program" in err and "Nothing was changed" in err


def test_self_test_line_with_a_broken_rule_file(box: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    (box["proj"] / ".claude").mkdir()
    (box["proj"] / ".claude" / "rge.agsl").write_text("BROKEN")
    monkeypatch.setattr(ci, "_run_self_test_timed", lambda h: (True, "exit 0", 1.0))
    out = run(ci.install, box, mode="enforce", self_test=True)[1]
    assert "Self-test: passed" in out and "with the bundled rules" in out


# --- the command line (T4, T8-1) -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version(flag: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli([flag]) == 0 and capsys.readouterr().out.strip() == f"rge {rge.__version__}"


@pytest.mark.parametrize("encoding", ["ascii", "cp437", "cp1252"])
def test_output_never_fails_on_a_letter(tmp_path: Path, encoding: str) -> None:
    proj, home = tmp_path / "Łódź项", tmp_path / "home"
    proj.mkdir()
    home.mkdir()
    (proj / "r.agsl").write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": encoding, "PYTHONPATH": SRC, "USERPROFILE": str(home), "HOME": str(home)}
    for args in (["validate", str(proj / "r.agsl")], ["validate", str(proj / "none.agsl")], ["cc", "install", str(proj), "--no-self-test"],
                 ["cc", "status", str(proj)], ["cc", "uninstall", str(proj)], ["init", str(proj)], ["uninstall", str(proj)]):
        r = subprocess.run([sys.executable, "-m", "rge", *args], env=env, capture_output=True)
        text = (r.stdout + r.stderr).decode(encoding)
        assert "codec" not in text, (args, text)
        assert r.returncode == (1 if "none.agsl" in args[-1] else 0), (args, text)


def test_messages_are_plain_ascii(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = tmp_path / "g.agsl", tmp_path / "b.agsl"
    good.write_text("RULE A : EVERYONE can git_push ON ANY -> escalate WHEN git_push COUNT >= 1 ;", encoding="utf-8")
    bad.write_text("RULE", encoding="utf-8")
    cli(["validate", str(good)])
    cli(["validate", str(bad)])
    cli(["check", "--policy", str(good), "--agent", "a", "--action", "x", "--resource", "y"])
    text = "".join(capsys.readouterr())
    assert text.isascii() and "OK - 1 rule(s)" in text and "INVALID - " in text


def test_init_help_says_what_force_does(capsys: pytest.CaptureFixture[str]) -> None:
    cli(["init", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "other entries in hooks.json are kept" in text


# --- rule files (T6) --------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["RULE R1 : EVERYONE CANNOT write_file ON ANY -> deny ;", "RULE R1 : EVERYONE cannot write_file ON ANY -> DENY ;",
                                  "RULE R1 : EVERYONE cannot write_file ON ANY -> block ;", "rule R1 : EVERYONE cannot write_file ON ANY -> deny ;"])
def test_a_wrong_word_says_which_words_exist(line: str) -> None:
    with pytest.raises(AGSLParseError) as e:
        parse_policy("# c\n" + line)
    text = str(e.value)
    assert text.startswith("Line 2: ") and "* CANNOT" not in text and "* DENY" not in text and "Token(" not in text
    assert ("cannot" in text) if "CANNOT" in line else ("escalate" in text) if "->" in line and "rule" not in line else "RULE" in text


def test_a_duplicate_rule_has_line_numbers() -> None:
    with pytest.raises(AGSLSemanticError) as e:
        parse_policy("RULE A : EVERYONE can git_push ON ANY -> escalate ;\n\nRULE A : EVERYONE can git_push ON ANY -> deny ;")
    assert str(e.value) == "Line 3: Duplicate rule ID 'A' (first used in line 1)"


@pytest.mark.parametrize("raw", [DEFAULT_POLICY_TEMPLATE.encode("utf-16"), ("# caf\xe9\n" + DEFAULT_POLICY_TEMPLATE).encode("cp1252")])
def test_a_rule_file_that_is_not_utf8(box: Any, raw: bytes, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    init(box["proj"])
    f = box["proj"] / ".agents" / "rge.agsl"
    f.write_bytes(raw)
    out = io.StringIO()
    agy_main(io.StringIO(json.dumps({"workspacePaths": [str(box["proj"])], "toolCall": {"name": "read_file", "args": {"Path": "a"}}})), out,
             home=str(box["home"]), log_dir=str(tmp_path / "l"))
    ans = json.loads(out.getvalue())
    assert ans["decision"] == "deny" and "rge.agsl" in ans["reason"] and "UTF-8" in ans["reason"]
    capsys.readouterr()
    assert cli(["validate", str(f)]) == 1 and "save it as UTF-8" in capsys.readouterr().err


def test_validate_names_the_right_host(box: Any, capsys: pytest.CaptureFixture[str]) -> None:
    for folder, host in ((".claude", "Claude Code"), (".agents", "Antigravity")):
        (box["proj"] / folder).mkdir(exist_ok=True)
        f = box["proj"] / folder / "rge.agsl"
        f.write_text("RULE R1 : EVERYONE cannot magic_action ON ANY -> deny ;", encoding="utf-8")
        cli(["validate", str(f)])
        line = next(x for x in capsys.readouterr().err.splitlines() if "magic_action" in x)
        assert host in line and ("Antigravity" in line) == (host == "Antigravity")


# --- local time (Krishna 2026-12-30) ------------------------------------------------------------------------------------------------

def test_log_files_follow_the_local_day(tmp_path: Path) -> None:
    now = datetime(2026, 12, 31, 20, 0, tzinfo=timezone.utc)
    assert logfiles.log_day(now) == now.astimezone().date()
    assert logfiles.log_day(datetime(2026, 12, 31, 23, 59)) == datetime(2026, 12, 31).date()
    p = append_record(tmp_path / "logs", {"x": 1}, now)
    assert p and p.name == f"{now.astimezone().date().isoformat()}.jsonl"


def test_local_day_in_another_zone(tmp_path: Path) -> None:
    """02:00 in India is still the day before in UTC: the file carries the Indian date."""
    code = ("import sys, time\nfrom datetime import datetime, timezone, timedelta\n"
            "from rge.shared import logfiles\n"
            "ist = timezone(timedelta(hours=5, minutes=30))\n"
            "print(logfiles.log_day(datetime(2027, 1, 1, 2, 0, tzinfo=ist).astimezone()))\n")
    r = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True)
    want = datetime(2027, 1, 1, 2, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))).astimezone().date()
    assert r.stdout.strip() == str(want), r.stderr


def test_claude_code_times_are_local(box: Any, tmp_path: Path) -> None:
    payload = {"cwd": str(box["proj"]), "tool_name": "Read", "tool_input": {"file_path": "a"}}
    cc_main(io.StringIO(json.dumps(payload)), io.StringIO(), io.StringIO(), environ={}, home=str(box["home"]), log_dir=str(tmp_path / "l"))
    rec = json.loads(next((tmp_path / "l").iterdir()).read_text())
    t = datetime.fromisoformat(rec["time"])
    assert t.utcoffset() == datetime.now().astimezone().utcoffset()


def test_a_time_rule_uses_the_local_clock_on_claude_code(box: Any, tmp_path: Path) -> None:
    now = datetime.now().astimezone()
    if not (now.hour or now.minute > 2) or (now.hour == 23 and now.minute > 56):
        pytest.skip("too close to midnight")
    a, b = (now - timedelta(minutes=2)).strftime("%H:%M"), (now + timedelta(minutes=2)).strftime("%H:%M")
    (box["proj"] / ".claude").mkdir()
    (box["proj"] / ".claude" / "rge.agsl").write_text(f"RULE T : EVERYONE cannot read_file ON ANY -> deny WHEN TIME AFTER {a} WHEN TIME BEFORE {b} ;")
    out = io.StringIO()
    payload = {"cwd": str(box["proj"]), "tool_name": "Glob", "tool_input": {"pattern": "*"}}
    cc_main(io.StringIO(json.dumps(payload)), out, io.StringIO(), environ={}, home=str(box["home"]), log_dir=str(tmp_path / "l"), mode="enforce")
    assert '"deny"' in out.getvalue()


def test_prune_speaks_of_today(box: Any, capsys: pytest.CaptureFixture[str]) -> None:
    cli(["logs", "prune", "--home", str(box["home"])])
    out = capsys.readouterr().out
    assert "UTC" not in out and str(datetime.now().date()) in out


def test_backup_names_are_local(box: Any) -> None:
    p = ci.save_backup(box["proj"] / "x.json", b"{}", box["home"] / "b", "local")
    stamp = datetime.strptime(p.name[:15], "%Y%m%dT%H%M%S")
    assert abs((datetime.now() - stamp).total_seconds()) < 60
