"""Tests for per-decision path lookup memory (step 2)."""

from __future__ import annotations

import os
import subprocess
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import rge.agy.hook as agy_hook
import rge.agy.paths as paths_mod
import rge.cc.hook as cc_hook
from rge.agy.hook import decide
from rge.agy.paths import DOCS_DIR, WORKSPACE, PathConfig, classify_path, normalize_path
from rge.cc.hook import decide_cc
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
AGY_POLICY = DOCS_RULES
CC_POLICY = (REPO_ROOT / "src" / "rge" / "cc" / "policies" / "cc.agsl").read_text(encoding="utf-8")
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def _mk_junction(link: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        pytest.skip(f"mklink /J failed: {proc.stdout} {proc.stderr}")


def _rm_junction(link: Path) -> None:
    # rmdir removes a Windows directory junction without touching its target.
    os.rmdir(link)


def _decide_agy(ws: Path, home: Path, cmd: str) -> Any:
    return decide(
        {
            "workspacePaths": [str(ws)],
            "artifactDirectoryPath": str(home / ".gemini" / "antigravity" / "brain" / "c1"),
            "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
        },
        AGY_POLICY,
        NOW,
        home=str(home),
        package_dir=PKG_DIR,
    )


def _decide_cc(ws: Path, home: Path, cmd: str) -> Any:
    return decide_cc(
        {
            "session_id": "s1",
            "cwd": str(ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "permission_mode": None,
        },
        session_root=str(ws),
        home=str(home),
        package_dir=PKG_DIR,
        now=NOW,
        policy_text=CC_POLICY,
    )


def _norm_probe_key(p: str) -> str:
    return p.replace("\\", "/").rstrip("/").lower()


# --- 1. Disk changes between two decisions are always seen -----------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_folder_replaced_by_junction_between_decisions_is_seen(tmp_path: Path) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    (ws / "scratch").mkdir()
    link = ws / "link"
    link.mkdir()
    home.mkdir()

    d1 = _decide_agy(ws, home, "echo hi > link/a.md")
    assert d1.decision == "allow", d1

    os.rmdir(link)
    _mk_junction(link, ws / "docs")

    d2 = _decide_agy(ws, home, "echo hi > link/a.md")
    assert (d2.decision, d2.rule_id) == ("deny", "DENY-DOCS-WRITE"), d2


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_junction_retargeted_and_removed_between_decisions_agy_and_cc(tmp_path: Path) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    (ws / ".claude").mkdir(parents=True)
    (ws / "scratch").mkdir(parents=True)
    home.mkdir()
    link = ws / "link"

    # Retarget for Antigravity (docs -> scratch)
    _mk_junction(link, ws / "docs")
    assert (_decide_agy(ws, home, "echo hi > link/a.md").decision) == "deny"

    _rm_junction(link)
    _mk_junction(link, ws / "scratch")
    assert (_decide_agy(ws, home, "echo hi > link/a.md").decision) == "allow"

    # Retarget for Claude Code (scratch -> .claude)
    assert (_decide_cc(ws, home, "echo hi > link/settings.json").decision) == "allow"
    _rm_junction(link)
    _mk_junction(link, ws / ".claude")
    d_cc = _decide_cc(ws, home, "echo hi > link/settings.json")
    assert (d_cc.decision, d_cc.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d_cc

    # Remove junction and replace with normal folder
    _rm_junction(link)
    link.mkdir()
    assert (_decide_cc(ws, home, "echo hi > link/settings.json").decision) == "allow"


def test_file_appears_and_disappears_between_decisions(tmp_path: Path) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    home.mkdir()
    script = ws / "run.py"

    # Missing script does not exist on disk -> allow
    d1 = _decide_agy(ws, home, "python run.py")
    assert d1.decision == "allow", d1

    # Script appears writing to docs -> force_ask (ESC-SCRIPT-DOCS)
    script.write_text("open('docs/a.md', 'w').write('x')\n", encoding="utf-8")
    d2 = _decide_agy(ws, home, "python run.py")
    assert (d2.decision, d2.rule_id) == ("force_ask", "ESC-SCRIPT-DOCS"), d2

    # Script disappears again -> allow
    script.unlink()
    d3 = _decide_agy(ws, home, "python run.py")
    assert d3.decision == "allow", d3


# --- 2. Exceptions leave nothing behind ------------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_exception_mid_decision_leaves_no_stale_memory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    (ws / ".claude").mkdir(parents=True)
    home.mkdir()
    link = ws / "link"
    link.mkdir()

    # Agy: prime cache inside adapt(), then raise before adapt returns.
    orig_adapt = agy_hook.adapt

    def failing_adapt(payload: Any, cfg: PathConfig) -> Any:
        assert classify_path("link/a.md", str(ws), cfg) == WORKSPACE
        raise RuntimeError("boom in adapt")

    monkeypatch.setattr(agy_hook, "adapt", failing_adapt)
    d_err = _decide_agy(ws, home, "echo hi > link/a.md")
    assert d_err.decision == "deny"
    monkeypatch.setattr(agy_hook, "adapt", orig_adapt)

    os.rmdir(link)
    _mk_junction(link, ws / "docs")
    d_after = _decide_agy(ws, home, "echo hi > link/a.md")
    assert (d_after.decision, d_after.rule_id) == ("deny", "DENY-DOCS-WRITE"), d_after

    # CC: prime cache inside cc_queries(), then raise.
    _rm_junction(link)
    link.mkdir()
    orig_cc_queries = cc_hook.cc_queries

    def failing_cc_queries(payload: dict[str, Any], cfg: PathConfig, session_root: str) -> Any:
        assert classify_path("link/settings.json", str(ws), cfg) == WORKSPACE
        raise RuntimeError("boom in cc_queries")

    monkeypatch.setattr(cc_hook, "cc_queries", failing_cc_queries)
    d_cc_err = _decide_cc(ws, home, "echo hi > link/settings.json")
    assert d_cc_err.decision == "error"
    monkeypatch.setattr(cc_hook, "cc_queries", orig_cc_queries)

    os.rmdir(link)
    _mk_junction(link, ws / ".claude")
    d_cc_after = _decide_cc(ws, home, "echo hi > link/settings.json")
    assert (d_cc_after.decision, d_cc_after.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d_cc_after


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_disk_error_answer_is_not_remembered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    home.mkdir()
    link = ws / "link"
    _mk_junction(link, ws / "docs")

    real_realpath = os.path.realpath
    failures = {"left": 2}  # one lookup asks twice: strictly, then the forgiving way

    def flaky_realpath(p: str, **kwargs: Any) -> str:
        norm = _norm_probe_key(p)
        if failures["left"] and norm.endswith("/link"):
            failures["left"] -= 1
            raise OSError("transient disk failure")
        return real_realpath(p, **kwargs)

    monkeypatch.setattr(paths_mod.os.path, "realpath", flaky_realpath)

    orig_adapt = agy_hook.adapt
    seen_inside: list[Any] = []

    def probe_adapt(payload: Any, cfg: PathConfig) -> Any:
        # First lookup hits OSError -> lexical fallback (WORKSPACE).
        seen_inside.append(classify_path("link/a.md", str(ws), cfg))
        # Second lookup in the SAME decision succeeds -> must NOT reuse error fallback.
        seen_inside.append(classify_path("link/a.md", str(ws), cfg))
        return orig_adapt(payload, cfg)

    monkeypatch.setattr(agy_hook, "adapt", probe_adapt)
    d = _decide_agy(ws, home, "echo hi > link/a.md")
    assert seen_inside == [WORKSPACE, DOCS_DIR]
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


# --- 3. Concurrent threads with different workspaces do not mix ------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_concurrent_threads_different_workspaces_do_not_mix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    ws_a, ws_b = tmp_path / "ws_a", tmp_path / "ws_b"
    (ws_a / "docs").mkdir(parents=True)
    (ws_a / ".claude").mkdir(parents=True)
    _mk_junction(ws_a / "link", ws_a / "docs")
    (ws_b / "docs").mkdir(parents=True)
    (ws_b / "link").mkdir(parents=True)

    barrier = threading.Barrier(2, timeout=5.0)
    orig_adapt = agy_hook.adapt

    def synced_adapt(payload: Any, cfg: PathConfig) -> Any:
        # Resolve first inside active decision, synchronize both threads, then resolve again.
        first = classify_path("link/a.md", payload["workspacePaths"][0], cfg)
        barrier.wait()
        second = classify_path("link/a.md", payload["workspacePaths"][0], cfg)
        assert first == second
        return orig_adapt(payload, cfg)

    monkeypatch.setattr(agy_hook, "adapt", synced_adapt)

    results: dict[str, Any] = {}
    errors: list[BaseException] = []

    def worker(name: str, ws: Path) -> None:
        try:
            results[name] = _decide_agy(ws, home, "echo hi > link/a.md")
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=("a", ws_a))
    t2 = threading.Thread(target=worker, args=("b", ws_b))
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    assert not errors
    assert (results["a"].decision, results["a"].rule_id) == ("deny", "DENY-DOCS-WRITE")
    assert results["b"].decision == "allow"

    # Also verify CC concurrent threads do not mix
    monkeypatch.setattr(agy_hook, "adapt", orig_adapt)
    _rm_junction(ws_a / "link")
    _mk_junction(ws_a / "link", ws_a / ".claude")
    barrier_cc = threading.Barrier(2, timeout=5.0)
    orig_cc = cc_hook.cc_queries

    def synced_cc(payload: dict[str, Any], cfg: PathConfig, session_root: str) -> Any:
        first = classify_path("link/settings.json", session_root, cfg)
        barrier_cc.wait()
        second = classify_path("link/settings.json", session_root, cfg)
        assert first == second
        return orig_cc(payload, cfg, session_root)

    monkeypatch.setattr(cc_hook, "cc_queries", synced_cc)
    cc_results: dict[str, Any] = {}

    def worker_cc(name: str, ws: Path) -> None:
        try:
            cc_results[name] = _decide_cc(ws, home, "echo hi > link/settings.json")
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t3 = threading.Thread(target=worker_cc, args=("a", ws_a))
    t4 = threading.Thread(target=worker_cc, args=("b", ws_b))
    t3.start()
    t4.start()
    t3.join(timeout=10.0)
    t4.join(timeout=10.0)

    assert not errors
    assert (cc_results["a"].decision, cc_results["a"].rule_id) == ("deny", "DENY-PROTECTED-WRITE")
    assert cc_results["b"].decision == "allow"


# --- 4. Environment, home, cwd, workspace_root, and resolve changes inside one decision count -----------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_env_home_cwd_and_resolve_changes_inside_same_decision_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "docs").mkdir(parents=True)
    (ws / "scratch").mkdir(parents=True)
    _mk_junction(ws / "link", ws / "docs")
    home_alt = tmp_path / "home_alt"
    (home_alt / ".gemini").mkdir(parents=True)
    home.mkdir()

    orig_adapt = agy_hook.adapt
    checks: dict[str, Any] = {}

    def env_adapt(payload: Any, cfg: PathConfig) -> Any:
        # Environment variable change
        monkeypatch.setenv("RGE_MEM_SUB", "scratch")
        checks["env1"] = classify_path("%RGE_MEM_SUB%/a.md", str(ws), cfg)
        monkeypatch.setenv("RGE_MEM_SUB", "docs")
        checks["env2"] = classify_path("%RGE_MEM_SUB%/a.md", str(ws), cfg)

        # Home env change
        monkeypatch.setenv("USERPROFILE", str(home))
        checks["home1"] = normalize_path("~/a.md", None, str(ws))
        monkeypatch.setenv("USERPROFILE", str(home_alt))
        checks["home2"] = normalize_path("~/a.md", None, str(ws))

        # Cwd change
        checks["cwd1"] = classify_path("a.md", str(ws / "scratch"), cfg)
        checks["cwd2"] = classify_path("a.md", str(ws / "docs"), cfg)

        # resolve=False vs resolve=True
        checks["lex"] = normalize_path("link/a.md", str(ws), str(ws), resolve=False)
        checks["res"] = normalize_path("link/a.md", str(ws), str(ws), resolve=True)
        return orig_adapt(payload, cfg)

    monkeypatch.setattr(agy_hook, "adapt", env_adapt)
    _decide_agy(ws, home, "git status")

    assert checks["env1"] == WORKSPACE
    assert checks["env2"] == DOCS_DIR
    assert checks["home1"] != checks["home2"]
    assert checks["cwd1"] == WORKSPACE
    assert checks["cwd2"] == DOCS_DIR
    assert checks["lex"].endswith("/link/a.md")
    assert checks["res"].endswith("/docs/a.md")


# --- 5. Disk is asked at most once per distinct path in one decision -------------------------------------------------


def test_disk_asked_at_most_once_per_distinct_path_in_one_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws, home = tmp_path / "ws", tmp_path / "home"
    (ws / "src").mkdir(parents=True)
    (ws / "build").mkdir()
    (ws / "docs").mkdir()
    (ws / ".claude").mkdir()
    home.mkdir()
    for i in range(10):
        (ws / "src" / f"f{i}.txt").write_text("x", encoding="utf-8")

    exists_counts: Counter[str] = Counter()
    realpath_counts: Counter[str] = Counter()
    orig_exists = os.path.exists
    orig_realpath = os.path.realpath

    def counting_exists(p: str) -> bool:
        exists_counts[_norm_probe_key(p)] += 1
        return orig_exists(p)

    def counting_realpath(p: str, **kwargs: Any) -> str:
        realpath_counts[_norm_probe_key(p)] += 1
        return orig_realpath(p, **kwargs)

    monkeypatch.setattr(paths_mod.os.path, "exists", counting_exists)
    monkeypatch.setattr(paths_mod.os.path, "realpath", counting_realpath)

    cmd = " && ".join(f"cp src/f{i}.txt build/g{i}.txt" for i in range(10))

    d_agy = _decide_agy(ws, home, cmd)
    assert d_agy.decision == "allow", d_agy
    assert exists_counts, "expected disk probes during decision"
    assert max(exists_counts.values()) == 1, f"exists called more than once: {exists_counts.most_common(5)}"
    assert max(realpath_counts.values()) == 1, f"realpath called more than once: {realpath_counts.most_common(5)}"

    exists_counts.clear()
    realpath_counts.clear()

    d_cc = _decide_cc(ws, home, cmd)
    assert d_cc.decision == "allow", d_cc
    assert exists_counts, "expected disk probes during CC decision"
    assert max(exists_counts.values()) == 1, f"CC exists called more than once: {exists_counts.most_common(5)}"
    assert max(realpath_counts.values()) == 1, f"CC realpath called more than once: {realpath_counts.most_common(5)}"


# --- 6. Outside a decision, normalize_path / classify_path behave as before ------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_outside_decision_sees_disk_changes_immediately(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "docs").mkdir(parents=True)
    link = ws / "link"
    link.mkdir()
    cfg = PathConfig(workspace_roots=(str(ws),))

    assert classify_path("link/a.md", str(ws), cfg) == WORKSPACE
    os.rmdir(link)
    _mk_junction(link, ws / "docs")
    assert classify_path("link/a.md", str(ws), cfg) == DOCS_DIR


# --- 7. Added in review: what the memory must keep apart ------------------------------------------------------------


def test_same_folders_on_two_drives_are_kept_apart(monkeypatch: pytest.MonkeyPatch) -> None:
    """`y:/same/f` is a link into docs, `x:/same/f` is not: neither answer may be given for the other drive."""
    real = {"x:/same/f": "x:/same/f", "y:/same/f": "y:/docs/f"}
    monkeypatch.setattr(paths_mod.os.path, "exists", lambda p: p in real)
    monkeypatch.setattr(paths_mod.os.path, "realpath", lambda p, **kwargs: real[p])
    monkeypatch.setattr(paths_mod, "_drive_is_remote", lambda drive: False)
    with paths_mod._path_cache_scope():
        for _ in range(2):
            assert normalize_path("X:/same/f", None, "") == "x:/same/f"
            assert normalize_path("Y:/same/f", None, "") == "y:/docs/f"


def test_config_folder_named_by_a_variable_follows_the_variable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A configured folder that still holds a variable is worked out again when the variable changes."""
    ws = tmp_path / "ws"
    (ws / "one").mkdir(parents=True)
    (ws / "two").mkdir()
    monkeypatch.delenv("RGE_MEM_GOV", raising=False)
    cfg = PathConfig(workspace_roots=(str(ws),), governance_dirs=("%RGE_MEM_GOV%",))  # unset here: kept as written
    with paths_mod._path_cache_scope():
        monkeypatch.setenv("RGE_MEM_GOV", "one")
        assert classify_path("one/f", str(ws), cfg) == paths_mod.GOVERNANCE_FILES
        monkeypatch.setenv("RGE_MEM_GOV", "two")
        assert classify_path("two/f", str(ws), cfg) == paths_mod.GOVERNANCE_FILES
        assert classify_path("one/f", str(ws), cfg) == WORKSPACE


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_disk_error_on_a_protected_folder_is_not_remembered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A protected folder that is a link and cannot be read once must protect its target again right after."""
    ws, store = tmp_path / "ws", tmp_path / "store"
    ws.mkdir()
    _mk_junction(tmp_path / "gov", store)
    cfg = PathConfig(workspace_roots=(str(ws),))
    # as written, not yet resolved (PathConfig resolves on creation, before the link could exist)
    object.__setattr__(cfg, "governance_dirs", (str(tmp_path / "gov"),))
    real_realpath, broken = os.path.realpath, {"on": True}

    def flaky(p: str, **kwargs: Any) -> str:
        if broken["on"] and _norm_probe_key(p).endswith("/gov"):
            raise OSError("not ready")
        return real_realpath(p, **kwargs)

    monkeypatch.setattr(paths_mod.os.path, "realpath", flaky)
    with paths_mod._path_cache_scope():
        classify_path(str(store / "rules"), None, cfg)
        broken["on"] = False
        assert classify_path(str(store / "rules"), None, cfg) == paths_mod.GOVERNANCE_FILES


# --- 8. Second review (Sonnet): disk errors that Python hides ------------------------------------------------------
# os.path.exists answers False, and realpath the path as written, when a folder cannot be read for a moment.


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
@pytest.mark.parametrize("error", [PermissionError(13, "busy"), OSError(22, "device not ready")])
def test_folder_that_cannot_be_read_for_a_moment_is_not_remembered_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    _mk_junction(ws / "jdocs", ws / "docs")
    cfg = PathConfig(workspace_roots=(str(ws),))
    real_exists, real_stat, broken = os.path.exists, os.stat, {"on": True}

    def is_link(p: Any) -> bool:
        return broken["on"] and _norm_probe_key(str(p)).endswith("/jdocs")

    def stat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if is_link(p):
            raise error
        return real_stat(p, *args, **kwargs)

    monkeypatch.setattr(paths_mod.os.path, "exists", lambda p: False if is_link(p) else real_exists(p))
    monkeypatch.setattr(paths_mod.os, "stat", stat)
    with paths_mod._path_cache_scope():
        assert classify_path("jdocs/a.md", str(ws), cfg) == WORKSPACE  # as before the change: nothing better is known
        broken["on"] = False
        assert classify_path("jdocs/a.md", str(ws), cfg) == DOCS_DIR


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_link_that_cannot_be_followed_for_a_moment_is_not_remembered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    _mk_junction(ws / "jdocs", ws / "docs")
    cfg = PathConfig(workspace_roots=(str(ws),))
    real_realpath, broken = os.path.realpath, {"on": True}

    def realpath(p: str, *, strict: bool = False) -> str:
        if broken["on"] and _norm_probe_key(p).endswith("/jdocs"):
            if strict:
                raise PermissionError(13, "busy")
            return p
        return real_realpath(p, strict=strict)

    monkeypatch.setattr(paths_mod.os.path, "realpath", realpath)
    with paths_mod._path_cache_scope():
        assert classify_path("jdocs/a.md", str(ws), cfg) == WORKSPACE
        broken["on"] = False
        assert classify_path("jdocs/a.md", str(ws), cfg) == DOCS_DIR


def test_only_a_missing_file_counts_as_surely_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "file").write_text("x", encoding="utf-8")
    assert paths_mod._surely_absent(str(tmp_path / "nope"))
    assert paths_mod._surely_absent(str(tmp_path / "file" / "below"))
    assert not paths_mod._surely_absent(str(tmp_path / "file"))

    def busy(p: Any, *args: Any, **kwargs: Any) -> None:
        raise PermissionError(13, "busy")

    with monkeypatch.context() as patch:  # undone before the assert, which needs a working os.stat to report
        patch.setattr(paths_mod.os, "stat", busy)
        absent = paths_mod._surely_absent(str(tmp_path / "nope"))
    assert not absent
