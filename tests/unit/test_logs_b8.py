"""Batch 4 item 8: dated logs for both hosts, automatic cleanup (keep 7 days) when a host's first file of the day
is created, and `rge logs prune` (everything before today). Design consult dev/B8 (Astra + Hydrogen)."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

import rge.shared.logfiles as lf
from rge.cli import main as cli_main
from rge.shared.logfiles import append_record, log_date, prune_folder

D = date(2026, 12, 23)
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)


def _name(d: date, n: int = 0) -> str:
    return f"{d.isoformat()}.jsonl" if n == 0 else f"{d.isoformat()}.{n}.jsonl"


def _seed(folder: Path, *names: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for n in names:
        (folder / n).write_text('{"old": true}\n', encoding="utf-8")


def _names(folder: Path) -> set[str]:
    return {p.name for p in folder.iterdir()}


def _junction_or_skip(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError) as exc:
        reason = exc
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    pytest.skip(f"cannot create a folder link: {reason}")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    return h


@pytest.fixture
def cc_dir(home: Path) -> Path:
    return home / ".rge" / "logs" / "claude-code"


# --- names --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,expected", [
    ("2026-12-01.jsonl", date(2026, 12, 1)),
    ("2026-12-01.1.jsonl", date(2026, 12, 1)),
    ("2026-12-01.123.jsonl", date(2026, 12, 1)),
    ("2028-02-29.jsonl", date(2028, 2, 29)),
    ("2026-12-01.0.jsonl", None),
    ("2026-12-01.01.jsonl", None),
    ("2026-02-30.jsonl", None),
    ("2026-13-01.jsonl", None),
    ("2026-12-01.JSONL", None),
    ("2026-12-01.jsonl.bak", None),
    ("x2026-12-01.jsonl", None),
    ("rge_audit.jsonl", None),
    ("notes.jsonl", None),
    ("\uff12026-12-01.jsonl", None),  # a full-width digit
    ("2026-12-0\u0661.jsonl", None),  # an Arabic-Indic digit
])
def test_log_names(name: str, expected: date | None) -> None:
    assert log_date(name) == expected


# --- writing ------------------------------------------------------------------------------------------------------

def test_file_is_named_by_the_date_on_this_computer(cc_dir: Path) -> None:
    moment = datetime(2026, 12, 23, 22, 0, tzinfo=timezone(timedelta(hours=-5)))  # item 27: local days, was UTC
    path = append_record(cc_dir, {"a": 1}, moment)
    assert path == cc_dir / f"{moment.astimezone().date()}.jsonl"
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 1}


def test_size_split(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lf, "LOG_MAX_BYTES", 20)
    for i in range(3):
        append_record(cc_dir, {"i": i, "pad": "x" * 10}, NOW)
    assert _names(cc_dir) == {_name(D), _name(D, 1), _name(D, 2)}


# --- automatic cleanup --------------------------------------------------------------------------------------------

def test_first_file_of_the_day_keeps_seven_days(home: Path, cc_dir: Path) -> None:
    old = [_name(D - timedelta(days=8)), _name(D - timedelta(days=7)), _name(D - timedelta(days=7), 1)]
    kept = [_name(D - timedelta(days=6)), _name(D - timedelta(days=6), 1), _name(D - timedelta(days=1)),
            _name(D + timedelta(days=1)), "2026-02-30.jsonl", "2026-12-01.0.jsonl", "notes.jsonl", "2020-01-01.JSONL",
            "rge_audit.jsonl"]
    _seed(cc_dir, *old, *kept)
    backup = home / ".rge" / "backups" / "20200101T000000-local-settings.json"
    backup.parent.mkdir(parents=True)
    backup.write_text("{}", encoding="utf-8")
    append_record(cc_dir, {"a": 1}, NOW, prune=True)
    assert _names(cc_dir) == set(kept) | {_name(D)}
    assert backup.read_text(encoding="utf-8") == "{}"


def test_later_calls_of_the_day_do_not_scan(cc_dir: Path) -> None:
    append_record(cc_dir, {"a": 1}, NOW, prune=True)
    _seed(cc_dir, "2020-01-01.jsonl")
    append_record(cc_dir, {"a": 2}, NOW, prune=True)
    assert "2020-01-01.jsonl" in _names(cc_dir)


def test_failed_first_write_skips_cleanup_that_day(cc_dir: Path) -> None:
    """Astra (design): a creator that dies after the exclusive create leaves today's file; later calls do not clean."""
    _seed(cc_dir, "2020-01-01.jsonl")
    (cc_dir / _name(D)).write_bytes(b"")
    append_record(cc_dir, {"a": 1}, NOW, prune=True)
    assert "2020-01-01.jsonl" in _names(cc_dir)
    append_record(cc_dir, {"a": 1}, NOW + timedelta(days=1), prune=True)  # retried the next day
    assert "2020-01-01.jsonl" not in _names(cc_dir)


def test_concurrent_first_writes_keep_every_line(cc_dir: Path) -> None:
    _seed(cc_dir, "2020-01-01.jsonl")
    n = 16
    barrier = threading.Barrier(n)
    errors: list[BaseException] = []

    def write(i: int) -> None:
        try:
            barrier.wait()
            append_record(cc_dir, {"i": i}, NOW, prune=True)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)
    threads = [threading.Thread(target=write, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    lines = (cc_dir / _name(D)).read_text(encoding="utf-8").splitlines()
    assert sorted(json.loads(x)["i"] for x in lines) == list(range(n))
    assert "2020-01-01.jsonl" not in _names(cc_dir)


def test_cleanup_failure_never_raises(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed(cc_dir, "2020-01-01.jsonl")

    def boom(*a, **k):
        raise PermissionError("denied")
    monkeypatch.setattr(lf.os, "unlink", boom)
    assert append_record(cc_dir, {"a": 1}, NOW, prune=True) == cc_dir / _name(D)
    monkeypatch.undo()
    assert "2020-01-01.jsonl" in _names(cc_dir)


def test_cleanup_is_time_boxed(cc_dir: Path) -> None:
    _seed(cc_dir, "2020-01-01.jsonl", "2020-01-02.jsonl")
    res = prune_folder(cc_dir, before=D, deadline=0.0)
    assert res.out_of_time and not res.deleted
    assert {"2020-01-01.jsonl", "2020-01-02.jsonl"} <= _names(cc_dir)


# --- delete safety ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("level", ["claude-code", "logs", ".rge"])
def test_linked_folder_is_refused(home: Path, tmp_path: Path, level: str) -> None:
    target = tmp_path / "elsewhere"
    target.mkdir()
    rge_dir = home / ".rge"
    if level == ".rge":
        link = rge_dir
        inner = target / "logs" / "claude-code"
    elif level == "logs":
        rge_dir.mkdir()
        link = rge_dir / "logs"
        inner = target / "claude-code"
    else:
        (rge_dir / "logs").mkdir(parents=True)
        link = rge_dir / "logs" / "claude-code"
        inner = target
    _seed(inner, "2020-01-01.jsonl")
    _junction_or_skip(link, target)
    cc = home / ".rge" / "logs" / "claude-code"
    res = prune_folder(cc, before=D)
    assert res.refused and "link or junction" in res.refused and not res.deleted
    assert (inner / "2020-01-01.jsonl").exists()
    # appends still go to a folder the user redirected (Hydrogen, design); only removal is refused
    assert append_record(cc, {"a": 1}, NOW) == cc / _name(D)
    assert (inner / "2020-01-01.jsonl").exists() and (inner / _name(D)).exists()


def test_hard_linked_old_file_is_skipped(cc_dir: Path, tmp_path: Path) -> None:
    keep = tmp_path / "my_copy.jsonl"
    keep.write_text("mine\n", encoding="utf-8")
    cc_dir.mkdir(parents=True)
    os.link(keep, cc_dir / "2020-01-01.jsonl")
    res = prune_folder(cc_dir, before=D)
    assert not res.deleted and res.skipped and keep.read_text(encoding="utf-8") == "mine\n"


def test_hard_linked_todays_file_is_not_written(cc_dir: Path, tmp_path: Path) -> None:
    """Astra/Hydrogen (design): a planted link named like today's file must not receive log lines."""
    other = tmp_path / "important.txt"
    other.write_text("keep me\n", encoding="utf-8")
    cc_dir.mkdir(parents=True)
    os.link(other, cc_dir / _name(D))
    assert append_record(cc_dir, {"a": 1}, NOW) is None
    assert other.read_text(encoding="utf-8") == "keep me\n"


def test_symlinked_todays_file_is_not_written(cc_dir: Path, tmp_path: Path) -> None:
    other = tmp_path / "important.txt"
    other.write_text("keep me\n", encoding="utf-8")
    cc_dir.mkdir(parents=True)
    try:
        os.symlink(other, cc_dir / _name(D))
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs a privilege here")
    assert append_record(cc_dir, {"a": 1}, NOW) is None
    assert other.read_text(encoding="utf-8") == "keep me\n"


def test_folder_named_like_a_log_is_skipped(cc_dir: Path) -> None:
    (cc_dir / "2020-01-01.jsonl").mkdir(parents=True)
    res = prune_folder(cc_dir, before=D)
    assert not res.deleted and res.skipped and (cc_dir / "2020-01-01.jsonl").is_dir()


@pytest.mark.skipif(sys.platform != "win32", reason="an open file blocks deletion only on Windows")
def test_locked_file_is_reported_and_others_removed(cc_dir: Path) -> None:
    _seed(cc_dir, "2020-01-01.jsonl", "2020-01-02.jsonl")
    with open(cc_dir / "2020-01-01.jsonl", "a", encoding="utf-8"):
        res = prune_folder(cc_dir, before=D)
    assert res.deleted == [str(cc_dir / "2020-01-02.jsonl")]
    assert len(res.failed) == 1 and "2020-01-01.jsonl" in res.failed[0]


def test_folder_changed_during_removal_stops(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed(cc_dir, "2020-01-01.jsonl", "2020-01-02.jsonl")
    real = lf._chain_problem
    calls = [0]

    def changed(p: str):
        calls[0] += 1
        return real(p) if calls[0] == 1 else f"{p} is a link or junction"
    monkeypatch.setattr(lf, "_chain_problem", changed)
    res = prune_folder(cc_dir, before=D)
    assert res.refused and not res.deleted
    assert {"2020-01-01.jsonl", "2020-01-02.jsonl"} <= _names(cc_dir)


def test_missing_folder_is_not_created(home: Path) -> None:
    res = prune_folder(home / ".rge" / "logs" / "antigravity", before=D)
    assert res.missing and not (home / ".rge").exists()


def test_manual_cutoff_keeps_today_and_later(cc_dir: Path) -> None:
    _seed(cc_dir, _name(D - timedelta(days=1)), _name(D - timedelta(days=1), 1), _name(D), _name(D, 1),
          _name(D + timedelta(days=1)))
    res = prune_folder(cc_dir, before=D)
    assert len(res.deleted) == 2
    assert _names(cc_dir) == {_name(D), _name(D, 1), _name(D + timedelta(days=1))}


def test_dry_run_deletes_nothing(cc_dir: Path) -> None:
    _seed(cc_dir, "2020-01-01.jsonl")
    res = prune_folder(cc_dir, before=D, dry_run=True)
    assert res.would_delete == [str(cc_dir / "2020-01-01.jsonl")] and not res.deleted
    assert "2020-01-01.jsonl" in _names(cc_dir)


# --- the command --------------------------------------------------------------------------------------------------

def _today() -> date:
    return datetime.now().date()


def test_cli_prune_both_hosts(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    t = _today()
    for host in ("claude-code", "antigravity"):
        _seed(home / ".rge" / "logs" / host, _name(t - timedelta(days=1)), _name(t), _name(t + timedelta(days=1)))
    assert cli_main(["logs", "prune", "--home", str(home), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert out.count("Would delete") == 2
    assert all(_name(t - timedelta(days=1)) in _names(home / ".rge" / "logs" / h) for h in ("claude-code", "antigravity"))
    assert cli_main(["logs", "prune", "--home", str(home)]) == 0
    for host in ("claude-code", "antigravity"):
        assert _names(home / ".rge" / "logs" / host) == {_name(t), _name(t + timedelta(days=1))}


def test_cli_prune_without_logs(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["logs", "prune", "--home", str(home)]) == 0
    assert "no log folder" in capsys.readouterr().out and not (home / ".rge").exists()


def test_cli_prune_reports_an_unsafe_folder_and_continues(home: Path, tmp_path: Path,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    t = _today()
    target = tmp_path / "elsewhere"
    _seed(target, _name(t - timedelta(days=3)))
    (home / ".rge" / "logs").mkdir(parents=True)
    _junction_or_skip(home / ".rge" / "logs" / "claude-code", target)
    _seed(home / ".rge" / "logs" / "antigravity", _name(t - timedelta(days=3)))
    assert cli_main(["logs", "prune", "--home", str(home)]) == 1
    captured = capsys.readouterr()
    assert "link or junction" in captured.err
    assert (target / _name(t - timedelta(days=3))).exists()
    assert not (home / ".rge" / "logs" / "antigravity" / _name(t - timedelta(days=3))).exists()


@pytest.mark.skipif(sys.platform != "win32", reason="an open file blocks deletion only on Windows")
def test_cli_prune_locked_file_exit_1(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = home / ".rge" / "logs" / "claude-code"
    _seed(folder, "2020-01-01.jsonl")
    with open(folder / "2020-01-01.jsonl", "a", encoding="utf-8"):
        assert cli_main(["logs", "prune", "--home", str(home)]) == 1
    assert "could not delete" in capsys.readouterr().err


# --- the hooks ----------------------------------------------------------------------------------------------------

def test_claude_code_hook_cleans_its_folder_and_stays_silent(home: Path) -> None:
    from rge.cc.hook import main as cc_main
    cc = home / ".rge" / "logs" / "claude-code"
    _seed(cc, "2020-01-01.jsonl")
    out, err = io.StringIO(), io.StringIO()
    payload = {"session_id": "s", "tool_use_id": "t", "cwd": str(home), "hook_event_name": "PreToolUse",
               "tool_name": "Read", "tool_input": {"file_path": "README.md"}}
    assert cc_main(io.StringIO(json.dumps(payload)), out, err, home=str(home), now=NOW) == 0
    assert out.getvalue() == "" and err.getvalue() == ""
    assert _names(cc) == {_name(D)}


def test_claude_code_hook_silent_when_logging_fails(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import rge.cc.hook as cc_hook

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(cc_hook, "append_record", boom)
    out, err = io.StringIO(), io.StringIO()
    payload = {"session_id": "s", "tool_use_id": "t", "cwd": str(home), "hook_event_name": "PreToolUse",
               "tool_name": "Read", "tool_input": {"file_path": "README.md"}}
    assert cc_hook.main(io.StringIO(json.dumps(payload)), out, err, home=str(home), now=NOW) == 0
    assert out.getvalue() == ""


def _agy_payload(ws: Path, tool: str = "view_file", args: dict | None = None) -> dict:
    return {"conversationId": "c", "workspacePaths": [str(ws)], "toolCall": {"name": tool,
            "args": args or {"AbsolutePath": str(ws / "README.md")}}}


def test_antigravity_hook_logs_centrally_with_the_workspace(home: Path, tmp_path: Path) -> None:
    from rge.agy.hook import main as agy_main
    from rge.agy.install import DEFAULT_POLICY_TEMPLATE
    ws = tmp_path / "proj"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "rge.agsl").write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
    import rge.agy.hook as agy_hook
    logs = Path(agy_hook._log_dir(str(home)))  # the hook's own folder (a throw-away home in tests), so it is cleaned
    _seed(logs, "2020-01-01.jsonl")
    out = io.StringIO()
    agy_main(io.StringIO(json.dumps(_agy_payload(ws))), out, now=NOW, home=str(home))
    assert json.loads(out.getvalue())["decision"] == "allow"
    rec = json.loads((logs / _name(D)).read_text(encoding="utf-8"))
    assert rec["workspace"] == str(ws) and rec["verdict"] == "allow" and rec["tool"] == "view_file"
    assert not (ws / ".agents" / "rge_audit.jsonl").exists()
    assert "2020-01-01.jsonl" not in _names(logs)


def test_antigravity_hook_logs_without_an_agents_folder(home: Path, tmp_path: Path) -> None:
    from rge.agy.hook import main as agy_main
    ws = tmp_path / "bare"
    ws.mkdir()
    logs = home / ".rge" / "logs" / "antigravity"
    out = io.StringIO()
    agy_main(io.StringIO(json.dumps(_agy_payload(ws))), out, now=NOW, home=str(home), log_dir=str(logs))
    assert json.loads(out.getvalue())["decision"] == "deny"  # no policy file: fail closed, as before
    assert json.loads((logs / _name(D)).read_text(encoding="utf-8"))["verdict"] == "deny"
    assert not (ws / ".agents").exists()


def test_antigravity_decision_unchanged_when_logging_fails(home: Path, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    import rge.agy.hook as agy_hook
    from rge.agy.install import DEFAULT_POLICY_TEMPLATE
    ws = tmp_path / "proj"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "rge.agsl").write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(agy_hook, "append_record", boom)
    out = io.StringIO()
    assert agy_hook.main(io.StringIO(json.dumps(_agy_payload(ws))), out, now=NOW, home=str(home)) == 0
    lines = out.getvalue().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["decision"] == "allow"


def test_tests_never_log_into_the_real_home() -> None:
    """The root conftest gives every test a throw-away home."""
    import rge.agy.hook as agy_hook
    real = os.path.join(os.path.expanduser("~"), ".rge", "logs", "antigravity")
    assert "rge_home" in agy_hook._log_dir("c:/users/tester") and "rge_home" in real


# --- round 2 (Astra round 1) --------------------------------------------------------------------------------------

def test_a_folder_given_by_the_caller_is_never_cleaned(home: Path, tmp_path: Path) -> None:
    """Astra round 1: only RGE's own ~/.rge/logs/<host> folder is cleaned; a custom folder may hold other dated files."""
    from rge.cc.hook import main as cc_main
    custom = tmp_path / "exports"
    _seed(custom, "2020-01-01.jsonl")
    assert append_record(custom, {"a": 1}, NOW) == custom / _name(D)
    payload = {"session_id": "s", "tool_use_id": "t", "cwd": str(home), "hook_event_name": "PreToolUse",
               "tool_name": "Read", "tool_input": {"file_path": "README.md"}}
    cc_main(io.StringIO(json.dumps(payload)), io.StringIO(), io.StringIO(), home=str(home), log_dir=str(custom),
            now=NOW + timedelta(days=1))
    assert "2020-01-01.jsonl" in _names(custom)


def test_each_host_cleans_only_its_own_folder(home: Path) -> None:
    cc = home / ".rge" / "logs" / "claude-code"
    agy = home / ".rge" / "logs" / "antigravity"
    _seed(cc, "2020-01-01.jsonl")
    append_record(agy, {"a": 1}, NOW, prune=True)
    assert "2020-01-01.jsonl" in _names(cc)


def test_cleanup_stops_scanning_when_out_of_time(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Astra round 1: the automatic cleanup streams the folder and checks the deadline per entry."""
    _seed(cc_dir, *[f"2020-01-{d:02d}.jsonl" for d in range(1, 21)])
    consumed = [0]
    real = lf.os.scandir

    class Counting:
        def __init__(self, it):
            self.it = it

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def __iter__(self):
            for e in self.it:
                consumed[0] += 1
                yield e
    monkeypatch.setattr(lf.os, "scandir", lambda p: Counting(real(p)))
    res = prune_folder(cc_dir, before=D, deadline=0.0)
    assert res.out_of_time and consumed[0] == 1 and not res.deleted  # streamed: one entry read, then stopped


def test_redirected_logs_folder_without_host_folders_is_refused(home: Path, tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    """Astra round 1: checked from the top, so the redirect is reported rather than "no log folder"."""
    empty = tmp_path / "empty"
    empty.mkdir()
    (home / ".rge").mkdir()
    _junction_or_skip(home / ".rge" / "logs", empty)
    res = prune_folder(home / ".rge" / "logs" / "claude-code", before=D)
    assert res.refused and not res.missing
    assert cli_main(["logs", "prune", "--home", str(home)]) == 1
    assert "link or junction" in capsys.readouterr().err


def test_short_write_fails_and_skips_cleanup(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Astra round 1: a short write is an error, and the day's cleanup does not run on it."""
    _seed(cc_dir, "2020-01-01.jsonl")
    real = lf.os.write
    monkeypatch.setattr(lf.os, "write", lambda fd, data: real(fd, data[:-1]))
    with pytest.raises(OSError, match="short write"):
        append_record(cc_dir, {"a": 1}, NOW, prune=True)
    monkeypatch.undo()
    assert "2020-01-01.jsonl" in _names(cc_dir)


# --- round 2 (Hydrogen round 1) -----------------------------------------------------------------------------------

def test_a_file_at_rge_is_refused_not_missing(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Hydrogen round 1: on Windows, lstat under a file raises FileNotFoundError; top-down checks report it."""
    (home / ".rge").write_text("x", encoding="utf-8")
    res = prune_folder(home / ".rge" / "logs" / "claude-code", before=D)
    assert res.refused and "not a folder" in res.refused and not res.missing
    assert cli_main(["logs", "prune", "--home", str(home)]) == 1
    assert (home / ".rge").read_text(encoding="utf-8") == "x"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle path")
def test_handle_closed_when_open_osfhandle_fails(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import _winapi
    import msvcrt
    closed: list[int] = []
    real_close = _winapi.CloseHandle

    def fail(handle, flags):
        raise OSError("no fd")

    def close(handle):
        closed.append(handle)
        return real_close(handle)
    monkeypatch.setattr(msvcrt, "open_osfhandle", fail)
    monkeypatch.setattr(_winapi, "CloseHandle", close)
    cc_dir.mkdir(parents=True)
    with pytest.raises(OSError, match="no fd"):
        lf._write_line(str(cc_dir / "x.jsonl"), b"{}\n", new=True)
    assert len(closed) == 1


# --- round 3 (Astra and Hydrogen round 2, non-blocking) -----------------------------------------------------------

@pytest.mark.parametrize("deadline", [None, 10**9])
def test_listing_error_is_reported_and_the_scan_closed(cc_dir: Path, monkeypatch: pytest.MonkeyPatch,
                                                       deadline: float | None) -> None:
    _seed(cc_dir, "2020-01-01.jsonl", "2020-01-02.jsonl")
    closed = [False]

    class Failing:
        def __init__(self, it):
            self.it = it

        def __enter__(self):
            return self

        def __exit__(self, *a):
            closed[0] = True
            return False

        def __iter__(self):
            yield next(iter(self.it))
            raise OSError("device error")

    def fail_listdir(p):
        raise OSError("device error")
    real = lf.os.scandir
    monkeypatch.setattr(lf.os, "scandir", lambda p: Failing(real(p)))
    monkeypatch.setattr(lf.os, "listdir", fail_listdir)
    res = prune_folder(cc_dir, before=D, deadline=deadline)
    assert res.refused and "device error" in res.refused
    if deadline is not None:
        assert closed[0] and len(res.deleted) == 1  # the entry read before the error was handled


def test_scan_closed_when_out_of_time(cc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed(cc_dir, "2020-01-01.jsonl", "2020-01-02.jsonl")
    closed = [False]
    real = lf.os.scandir

    class Tracking:
        def __init__(self, it):
            self.it = it

        def __enter__(self):
            return self

        def __exit__(self, *a):
            closed[0] = True
            return False

        def __iter__(self):
            return iter(self.it)
    monkeypatch.setattr(lf.os, "scandir", lambda p: Tracking(real(p)))
    res = prune_folder(cc_dir, before=D, deadline=0.0)
    assert res.out_of_time and closed[0]
