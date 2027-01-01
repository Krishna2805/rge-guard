"""Batch 4 item 6 (Krishna 2026-12-14, option a): a project rule file keeps replacing the bundled defaults
(`<project>/.claude/rge.agsl` for Claude Code, `<project>/.agents/rge.agsl` for Antigravity). New: `rge cc rules`
writes a starter copy of the bundled Claude Code rules, and RGE warns when a custom file has no rule for an action and
resource that a default rule covers (`rge cc status`, `rge cc install`, `rge validate`, and `rge init` when it keeps
an existing Antigravity rule file)."""

from __future__ import annotations

import io
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.agy.install import install as agy_install
from rge.cc import install as ci
from rge.cc.hook import BUNDLED_POLICY, decide_cc

REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")
PKG_PARENT = str(REPO / "src")
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
BUNDLED_IDS = [r.id for r in parse_policy(BUNDLED_POLICY.read_text(encoding="utf-8"))]
ONLY_DENY = ("RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;\n"
             "RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;\n")


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    (p / ".claude").mkdir(parents=True)
    (tmp_path / "home").mkdir()
    return p


def _home(proj: Path) -> str:
    return str(proj.parent / "home")


def _rules(proj: Path) -> Path:
    return proj / ".claude" / "rge.agsl"


def _run(fn: Any, **kw: Any) -> tuple[int, str]:
    out = io.StringIO()
    kw.setdefault("out", out)
    kw.setdefault("err", out)
    code = fn(**kw)
    return code, out.getvalue()


# --- the starter command -------------------------------------------------------------------------------------------

def test_starter_writes_the_bundled_rules(proj: Path) -> None:
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 0, text
    body = _rules(proj).read_text(encoding="utf-8")
    assert [r.id for r in parse_policy(body)] == BUNDLED_IDS
    assert "replaces the bundled rules" in body  # the header says what the file does
    assert str(_rules(proj)) in text


def test_the_hook_uses_the_starter_file(proj: Path) -> None:
    _run(ci.write_starter_rules, project_dir=str(proj))
    payload = {"session_id": "s", "hook_event_name": "PreToolUse", "cwd": str(proj), "tool_name": "Bash",
               "tool_input": {"command": "git push"}}
    d = decide_cc(payload, session_root=str(proj), home=_home(proj), package_dir=PKG, now=NOW)
    assert d.policy_source == str(_rules(proj))
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-GIT-PUSH"), d


def test_starter_keeps_an_existing_file(proj: Path) -> None:
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1
    assert _rules(proj).read_text(encoding="utf-8") == ONLY_DENY
    assert "--force" in text and "ESC-RECURSIVE-DEL" in text  # it also says what the file lacks


def test_starter_force_saves_the_old_file(proj: Path) -> None:
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.write_starter_rules, project_dir=str(proj), force=True)
    assert code == 0, text
    backups = sorted((proj / ".claude").glob("rge.agsl.bak*"))
    assert len(backups) == 1 and backups[0].read_text(encoding="utf-8") == ONLY_DENY
    assert [r.id for r in parse_policy(_rules(proj).read_text(encoding="utf-8"))] == BUNDLED_IDS
    _rules(proj).write_text(ONLY_DENY + "# second\n", encoding="utf-8")
    assert _run(ci.write_starter_rules, project_dir=str(proj), force=True)[0] == 0
    assert len(list((proj / ".claude").glob("rge.agsl.bak*"))) == 2  # an earlier backup is never overwritten


def test_starter_dry_run_writes_nothing(proj: Path) -> None:
    code, text = _run(ci.write_starter_rules, project_dir=str(proj), dry_run=True)
    assert code == 0 and not _rules(proj).exists()
    assert str(_rules(proj)) in text


def test_starter_creates_the_claude_folder(tmp_path: Path) -> None:
    p = tmp_path / "bare"
    p.mkdir()
    assert _run(ci.write_starter_rules, project_dir=str(p))[0] == 0
    assert (p / ".claude" / "rge.agsl").is_file()


def test_starter_refuses_a_missing_project(tmp_path: Path) -> None:
    code, text = _run(ci.write_starter_rules, project_dir=str(tmp_path / "nope"))
    assert code == 1 and "not found" in text


# --- what counts as a missing default ------------------------------------------------------------------------------

def _missing(custom: str, principals: tuple[str, ...] = ("ClaudeCodeAgent",)) -> list[str]:
    from rge.agsl.coverage import missing_defaults
    return [r.id for r in missing_defaults(parse_policy(custom), parse_policy(BUNDLED_POLICY.read_text(encoding="utf-8")),
                                           principals)]


def test_missing_defaults_lists_uncovered_rules() -> None:
    missing = _missing(ONLY_DENY)
    assert "DENY-PROTECTED-WRITE" not in missing and "DENY-PROTECTED-DEL" not in missing
    assert "ESC-RECURSIVE-DEL" in missing and "ESC-OPAQUE" in missing
    assert _missing(BUNDLED_POLICY.read_text(encoding="utf-8")) == []


def test_a_changed_effect_still_covers_the_default() -> None:
    # the documented way to block tree deletes instead of asking is not a missing rule
    custom = ONLY_DENY + "RULE DENY-RECURSIVE-DEL : EVERYONE cannot delete_recursive ON ANY -> deny ;\n"
    assert "ESC-RECURSIVE-DEL" not in _missing(custom)


def test_a_rule_on_any_covers_a_specific_resource() -> None:
    custom = "RULE W : EVERYONE cannot write_file ON ANY -> deny ;\n"
    assert "DENY-PROTECTED-WRITE" not in _missing(custom) and "ESC-INSTRUCTIONS-WRITE" not in _missing(custom)


def test_a_rule_for_another_agent_does_not_cover() -> None:
    custom = ("RULE A : SomeOtherAgent cannot write_file ON Protected -> deny ;\n"
              "RULE B : ClaudeCodeAgent cannot delete_file ON Protected -> deny ;\n")
    missing = _missing(custom)
    assert "DENY-PROTECTED-WRITE" in missing and "DENY-PROTECTED-DEL" not in missing


# --- where the warning shows -------------------------------------------------------------------------------------

def test_status_names_the_rule_file_and_missing_defaults(proj: Path) -> None:
    code, text = _run(ci.status, project_dir=str(proj), home=_home(proj))
    assert code == 0 and "Rules: bundled" in text
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.status, project_dir=str(proj), home=_home(proj))
    assert code == 0
    assert str(_rules(proj)) in text and "replaces the bundled rules" in text
    assert "Warning" in text and "ESC-RECURSIVE-DEL" in text and "rge cc rules" in text


def test_status_reports_an_invalid_rule_file(proj: Path) -> None:
    _rules(proj).write_text("RULE X : EVERYONE can delete_recursive ON ANY -> deny ;\n", encoding="utf-8")
    code, text = _run(ci.status, project_dir=str(proj), home=_home(proj))
    assert code == 0 and "invalid" in text.lower()


def test_status_is_quiet_for_a_full_copy(proj: Path) -> None:
    _run(ci.write_starter_rules, project_dir=str(proj))
    code, text = _run(ci.status, project_dir=str(proj), home=_home(proj))
    assert code == 0 and "replaces the bundled rules" in text and "Warning" not in text


def test_install_warns_about_missing_defaults(proj: Path) -> None:
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.install, project_dir=str(proj), home=_home(proj), python_exe=sys.executable,
                      pkg_parent=PKG_PARENT, self_test=False)
    assert code == 0, text
    assert "Warning" in text and "ESC-RECURSIVE-DEL" in text


def test_validate_compares_a_claude_code_rule_file(proj: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    assert main(["validate", str(_rules(proj))]) == 0
    captured = capsys.readouterr()
    assert "ESC-RECURSIVE-DEL" in captured.err and "Claude Code" in captured.err


def test_validate_compares_an_antigravity_rule_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    f = tmp_path / "p" / ".agents" / "rge.agsl"
    f.parent.mkdir(parents=True)
    f.write_text(DEFAULT_POLICY_TEMPLATE.replace("RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;\n", ""),
                 encoding="utf-8")
    assert main(["validate", str(f)]) == 0
    captured = capsys.readouterr()
    assert "ESC-OPAQUE" in captured.err and "Antigravity" in captured.err


def test_validate_other_files_are_not_compared(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    f = tmp_path / "mine.agsl"
    f.write_text(ONLY_DENY, encoding="utf-8")
    assert main(["validate", str(f)]) == 0
    assert "no rule for" not in capsys.readouterr().err.lower()  # round 2 (Astra): the real warning text


def test_init_keeping_an_old_antigravity_file_lists_the_new_lines(tmp_path: Path) -> None:
    p = tmp_path / "agyproj"
    (p / ".agents").mkdir(parents=True)
    old = DEFAULT_POLICY_TEMPLATE.replace("RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;\n", "")
    (p / ".agents" / "rge.agsl").write_text(old, encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert agy_install(project_dir=p, python_exe=sys.executable, package_parent=PKG_PARENT, stdout=out, stderr=err) == 0
    text = out.getvalue() + err.getvalue()
    assert "kept existing policy" in text
    assert "RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;" in text  # the line to add
    assert (p / ".agents" / "rge.agsl").read_text(encoding="utf-8") == old  # the file itself is not changed


def test_cli_wiring(proj: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    assert main(["cc", "rules", str(proj), "--dry-run"]) == 0 and not _rules(proj).exists()
    assert main(["cc", "rules", str(proj)]) == 0 and _rules(proj).is_file()
    assert main(["cc", "rules", str(proj)]) == 1
    assert main(["cc", "rules", str(proj), "--force"]) == 0


def test_the_warning_says_what_happens_without_each_default(proj: Path) -> None:
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    text = " ".join(ci.rules_report(str(proj))[1])
    assert "ESC-GIT-PUSH (git_push ON ANY -> escalate): now allowed" in text
    assert "ESC-SCRIPT-PROTECTED (script_write ON Protected -> escalate): still asks (built-in)" in text
    assert "ESC-INSTRUCTIONS-WRITE (write_file ON AgentInstructions -> escalate): still asks (built-in)" in text
    assert "ALLOW-SCRIPT-DOCS (script_write ON DocsDir -> allow): now asks (built-in)" in text


# --- round 2 (Astra and Hydrogen, item 6 round 1) -------------------------------------------------------------------

import os  # noqa: E402

from rge.agsl.engine import PolicyEngine  # noqa: E402
from rge.agy.hook import builtin_escalation, policy_support  # noqa: E402
from rge.shared.models import PolicyQuery, make_default_context  # noqa: E402


def test_round2_a_time_bounded_rule_does_not_cover() -> None:  # Hydrogen
    custom = "RULE W : EVERYONE cannot write_file ON Protected -> deny WHEN TIME AFTER 09:00 WHEN TIME BEFORE 17:00 ;\n"
    assert "DENY-PROTECTED-WRITE" in _missing(custom)


def test_round2_unless_approved_by_still_covers() -> None:  # a no-op in hook mode: the rule always applies
    custom = "RULE G : EVERYONE can git_clean_force ON ANY -> escalate UNLESS APPROVED BY Supervisor ;\n"
    assert "ESC-GIT-CLEAN" not in _missing(custom)


def test_round2_a_scoped_ask_covers_an_any_default() -> None:  # Hydrogen: the engine matches it for ANY queries
    assert "ESC-GIT-PUSH" not in _missing("RULE G : EVERYONE can git_push ON origin -> escalate ;\n")
    assert "ESC-GIT-PUSH" in _missing("RULE G : EVERYONE can git_push ON origin -> allow ;\n")


def _outcome(rules: list, action: str, resource: str, agent: str) -> tuple[str, list[str]]:
    """The hook's evaluation of one query, as both hooks do it (engine, then the built-in ask)."""
    engine = PolicyEngine(rules=rules, default_decision="allow")
    ctx = make_default_context(timestamp=NOW, approval_state={}, action_counts={}, risk_score=0.0)
    d = engine.check(PolicyQuery(agent_id=agent, action=action, resource=resource, context=ctx))
    if d.decision == "allow" and not d.policy_ids and builtin_escalation(action, resource):
        return "escalate", [builtin_escalation(action, resource)]
    return d.decision, list(d.policy_ids)


@pytest.mark.parametrize("host", ["cc", "agy"])
def test_round2_every_warning_matches_the_hook(host: str) -> None:  # both reviewers: parity with the real decision
    from rge.agsl.coverage import describe, missing_defaults
    text = BUNDLED_POLICY.read_text(encoding="utf-8") if host == "cc" else DEFAULT_POLICY_TEMPLATE
    agent = "ClaudeCodeAgent" if host == "cc" else "AntigravityAgent"
    defaults = parse_policy(text)
    for d in defaults:
        if d.id.startswith("ESC-README-"):
            continue  # an example that users replace (item 34): never reported as missing
        rest = [r for r in defaults if r.id != d.id]
        assert [r.id for r in missing_defaults(rest, defaults, (agent,))] == [d.id], d.id
        decision, ids = _outcome(rest, d.action, d.resource, agent)
        said = describe(d, builtin_escalation)
        if said.endswith("now allowed"):
            assert (decision, ids) == ("allow", []), (d.id, decision, ids)
        else:
            assert said.endswith("asks (built-in)") and decision == "escalate" and ids[0].startswith("RGE-BUILTIN"), \
                (d.id, said, decision, ids)


def test_round2_an_unsupported_file_is_reported_before_coverage(proj: Path) -> None:  # both
    _rules(proj).write_text("RULE W : EVERYONE cannot write_file ON Protected -> deny WHEN write_file COUNT >= 1 ;\n",
                            encoding="utf-8")
    assert not policy_support(_rules(proj).read_text(encoding="utf-8")).ok
    text = " ".join(ci.rules_report(str(proj))[1])
    assert "COUNT" in text and "now allowed" not in text and "no rule for" not in text


def test_round2_validate_skips_coverage_for_an_unsupported_file(proj: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    _rules(proj).write_text("RULE W : EVERYONE cannot write_file ON Protected -> deny WHEN write_file COUNT >= 1 ;\n",
                            encoding="utf-8")
    main(["validate", str(_rules(proj))])
    err = capsys.readouterr().err
    assert "COUNT" in err and "no rule for" not in err


def test_round2_validate_a_relative_path_inside_the_folder(proj: Path, capsys: pytest.CaptureFixture[str],
                                                          monkeypatch: pytest.MonkeyPatch) -> None:  # Hydrogen
    from rge.cli import main
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    monkeypatch.chdir(proj / ".claude")
    assert main(["validate", "rge.agsl"]) == 0
    assert "ESC-RECURSIVE-DEL" in capsys.readouterr().err


def test_round2_repeat_install_still_warns(proj: Path) -> None:  # both
    kw = dict(project_dir=str(proj), home=_home(proj), python_exe=sys.executable, pkg_parent=PKG_PARENT,
              self_test=False)
    assert _run(ci.install, **kw)[0] == 0
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.install, **kw)
    assert code == 0 and "already installed" in text and "ESC-RECURSIVE-DEL" in text
    code, text = _run(ci.install, dry_run=True, **kw)
    assert code == 0 and "ESC-RECURSIVE-DEL" in text


def test_round2_recovery_command_names_the_project(proj: Path) -> None:  # Astra
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    text = " ".join(ci.rules_report(str(proj))[1])
    assert f'rge cc rules "{proj}" --force' in text


def test_round2_the_warning_explains_log_only(proj: Path) -> None:  # both: the decision vs what the host does
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    text = " ".join(ci.rules_report(str(proj))[1])
    assert "no other rule" in text and "log-only" in text


def test_round2_a_failed_write_keeps_the_original(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # Astra
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    before = _rules(proj).read_bytes()

    def boom(*_a: Any, **_k: Any) -> None:
        raise OSError("disk full")
    monkeypatch.setattr(ci.os, "replace", boom)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj), force=True)
    assert code == 1 and "disk full" in text
    assert _rules(proj).read_bytes() == before
    assert not [p for p in (proj / ".claude").iterdir() if p.name.endswith(".tmp")]  # no staging file left


def test_round2_a_taken_backup_name_is_never_reused(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # Astra
    monkeypatch.setattr(ci, "_backup_stamp", lambda: "20261221-120000")
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    taken = proj / ".claude" / "rge.agsl.bak-20261221-120000"
    taken.write_text("someone else's backup", encoding="utf-8")
    assert _run(ci.write_starter_rules, project_dir=str(proj), force=True)[0] == 0
    assert taken.read_text(encoding="utf-8") == "someone else's backup"
    assert (proj / ".claude" / "rge.agsl.bak-20261221-120000-2").read_text(encoding="utf-8") == ONLY_DENY


def test_round2_forced_dry_run_changes_nothing(proj: Path) -> None:  # Astra
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    code, text = _run(ci.write_starter_rules, project_dir=str(proj), force=True, dry_run=True)
    assert code == 0 and "saving the current file" in text
    assert _rules(proj).read_text(encoding="utf-8") == ONLY_DENY
    assert not list((proj / ".claude").glob("rge.agsl.bak*"))


def test_round2_a_folder_at_the_target_is_refused(proj: Path) -> None:  # both
    _rules(proj).mkdir()
    for kw in ({"force": True}, {"force": True, "dry_run": True}, {}):
        code, text = _run(ci.write_starter_rules, project_dir=str(proj), **kw)
        assert code == 1 and "not a regular file" in text, kw
    assert _rules(proj).is_dir()


def test_round2_invalid_utf8_is_reported_and_kept(proj: Path) -> None:  # Astra
    raw = b"RULE X : EVERYONE cannot write_file ON Protected -> deny ;\n\xff\xfe\n"
    _rules(proj).write_bytes(raw)
    text = " ".join(ci.rules_report(str(proj))[1])
    assert "invalid" in text.lower()
    assert _run(ci.write_starter_rules, project_dir=str(proj), force=True)[0] == 0
    assert next((proj / ".claude").glob("rge.agsl.bak*")).read_bytes() == raw


def _link(link: Path, target: Path, folder: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=folder)
        return
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink right
        reason = exc
    if folder and sys.platform == "win32":  # a junction needs no special right (the usual Windows folder link)
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    pytest.skip(f"cannot create a symlink here: {reason}")


@pytest.mark.parametrize("force", [False, True])
def test_round2_a_linked_file_is_refused(proj: Path, tmp_path: Path, force: bool) -> None:  # both
    outside = tmp_path / "outside.agsl"
    outside.write_text(ONLY_DENY, encoding="utf-8")
    _link(_rules(proj), outside)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj), force=force)
    assert code == 1 and "link" in text
    assert outside.read_text(encoding="utf-8") == ONLY_DENY


def test_round2_a_dangling_link_is_refused(proj: Path, tmp_path: Path) -> None:  # Hydrogen
    gone = tmp_path / "gone" / "x.agsl"
    _link(_rules(proj), gone)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1 and "link" in text and not gone.exists()


def test_round2_a_linked_claude_folder_is_refused(tmp_path: Path) -> None:  # Astra
    p = tmp_path / "p2"
    p.mkdir()
    real = tmp_path / "elsewhere"
    real.mkdir()
    _link(p / ".claude", real, folder=True)
    code, text = _run(ci.write_starter_rules, project_dir=str(p))
    assert code == 1 and "link" in text and not (real / "rge.agsl").exists()


def test_round2_init_does_not_repeat_the_invalid_file_warning(tmp_path: Path) -> None:  # Hydrogen
    p = tmp_path / "agybad"
    (p / ".agents").mkdir(parents=True)
    (p / ".agents" / "rge.agsl").write_text("RULE X : EVERYONE can write_file ON ANY -> deny ;\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    agy_install(project_dir=p, python_exe=sys.executable, package_parent=PKG_PARENT, stdout=out, stderr=err)
    text = (out.getvalue() + err.getvalue()).lower()
    assert text.count("unparsable policy") == 1 and "add these lines" not in text  # round 3 (Astra): exactly one


# --- round 3 (Astra round 2; Hydrogen round 2 notes) -----------------------------------------------------------------

def test_round3_a_failed_first_write_leaves_no_file(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # Astra
    real_fdopen = ci.os.fdopen

    class Broken:
        def __init__(self, fh: Any) -> None:
            self.fh = fh

        def __enter__(self) -> "Broken":
            return self

        def __exit__(self, *a: Any) -> None:
            self.fh.close()

        def write(self, _data: bytes) -> int:
            raise OSError("disk full")

    monkeypatch.setattr(ci.os, "fdopen", lambda fd, mode="r": Broken(real_fdopen(fd, mode)))
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1 and "disk full" in text and "existing file" not in text  # Hydrogen: no such file yet
    assert not os.path.lexists(_rules(proj))
    assert not [p for p in (proj / ".claude").iterdir() if p.name.endswith(".tmp")]


def test_round3_no_hard_links_falls_back_and_still_leaves_no_partial_file(proj: Path,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    def no_link(*_a: Any, **_k: Any) -> None:
        raise OSError("hard links not supported")
    monkeypatch.setattr(ci.os, "link", no_link)
    monkeypatch.setattr(ci, "_RENAME_IS_EXCLUSIVE", True)  # Astra round 5: the same on every platform
    assert _run(ci.write_starter_rules, project_dir=str(proj))[0] == 0  # the fallback publishes the file
    assert [r.id for r in parse_policy(_rules(proj).read_text(encoding="utf-8"))] == BUNDLED_IDS
    assert not [p for p in (proj / ".claude").iterdir() if p.name.endswith(".tmp")]


def test_round3_a_file_appearing_meanwhile_is_kept(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_link = ci.os.link

    def racer(src: Any, dst: Any, *a: Any, **k: Any) -> None:
        Path(dst).write_text("someone else's rules", encoding="utf-8")  # appears between the check and the publish
        real_link(src, dst, *a, **k)
    monkeypatch.setattr(ci.os, "link", racer)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1 and _rules(proj).read_text(encoding="utf-8") == "someone else's rules"


def test_round3_init_never_suggests_a_duplicate_rule_id(tmp_path: Path) -> None:  # Astra
    p = tmp_path / "agytime"
    (p / ".agents").mkdir(parents=True)
    custom = DEFAULT_POLICY_TEMPLATE.replace(
        "RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;",
        "RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate WHEN TIME AFTER 09:00 "
        "WHEN TIME BEFORE 17:00 ;")
    custom = "".join(ln for ln in custom.splitlines(keepends=True) if not ln.startswith("RULE ESC-GIT-PUSH "))
    (p / ".agents" / "rge.agsl").write_text(custom, encoding="utf-8")
    out = io.StringIO()
    agy_install(project_dir=p, python_exe=sys.executable, package_parent=PKG_PARENT, stdout=out, stderr=io.StringIO())
    text = out.getvalue()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("RULE ")]
    assert any(ln.startswith("RULE ESC-GIT-PUSH ") for ln in lines)  # an absent default: the line to add
    assert not any(ln.startswith("RULE ESC-OPAQUE ") for ln in lines)  # its ID exists: review, not add
    assert "ESC-OPAQUE" in text and "review" in text.lower()
    parse_policy(custom + "\n".join(lines) + "\n")  # applying the suggestion keeps the file valid


def test_round3_the_qualification_is_the_same_everywhere(proj: Path, tmp_path: Path,
                                                         capsys: pytest.CaptureFixture[str]) -> None:  # Astra
    from rge.cli import main
    _rules(proj).write_text(ONLY_DENY, encoding="utf-8")
    main(["validate", str(_rules(proj))])
    assert "no other rule" in capsys.readouterr().err
    p = tmp_path / "agyq"
    (p / ".agents").mkdir(parents=True)
    (p / ".agents" / "rge.agsl").write_text(ONLY_DENY, encoding="utf-8")
    out = io.StringIO()
    agy_install(project_dir=p, python_exe=sys.executable, package_parent=PKG_PARENT, stdout=out, stderr=io.StringIO())
    assert "no other rule" in out.getvalue()


@pytest.mark.parametrize("window", ["WHEN TIME AFTER 09:00 WHEN TIME BEFORE 09:00", "WHEN TIME AFTER 00:00"])
def test_round3_a_window_that_always_applies_covers(window: str) -> None:  # Astra: equal bounds match at all times
    assert "DENY-PROTECTED-WRITE" not in _missing(f"RULE W : EVERYONE cannot write_file ON Protected -> deny {window} ;\n")


def test_round3_init_reports_an_undecodable_rule_file_once(tmp_path: Path) -> None:  # Astra
    p = tmp_path / "agyutf"
    (p / ".agents").mkdir(parents=True)
    (p / ".agents" / "rge.agsl").write_bytes(b"RULE X : EVERYONE cannot write_file ON Protected -> deny ;\n\xff\xfe\n")
    out, err = io.StringIO(), io.StringIO()
    assert agy_install(project_dir=p, python_exe=sys.executable, package_parent=PKG_PARENT, stdout=out,
                       stderr=err) == 0
    text = (out.getvalue() + err.getvalue()).lower()
    assert text.count("unparsable policy") == 1


def test_round3_validate_keeps_the_folder_of_a_linked_rule_file(proj: Path, tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:  # Hydrogen
    from rge.cli import main
    shared = tmp_path / "shared.agsl"
    shared.write_text(ONLY_DENY, encoding="utf-8")
    _link(_rules(proj), shared)
    main(["validate", str(_rules(proj))])
    assert "ESC-RECURSIVE-DEL" in capsys.readouterr().err


# --- round 4 (Astra round 3: the no-hard-link fallback stays exclusive; cleanup is not a failed write) --------------

def _no_hard_links(monkeypatch: pytest.MonkeyPatch, before: Any = None) -> None:
    def no_link(src: Any, dst: Any, *a: Any, **k: Any) -> None:
        if before is not None:
            before(Path(dst))
        raise OSError("hard links not supported")
    monkeypatch.setattr(ci.os, "link", no_link)


def test_round4_fallback_keeps_a_file_created_meanwhile(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # round 5: the fallback publishes the finished temp file with a non-overwriting rename; a file that appears just
    # before it is kept (Astra's window)
    _no_hard_links(monkeypatch)
    monkeypatch.setattr(ci, "_RENAME_IS_EXCLUSIVE", True)
    real_rename = ci.os.rename

    def racy_rename(src: Any, dst: Any) -> None:
        if Path(dst) == _rules(proj):
            _rules(proj).write_text("someone else's rules", encoding="utf-8")
        real_rename(src, dst)
    monkeypatch.setattr(ci.os, "rename", racy_rename)
    if sys.platform != "win32":
        pytest.skip("os.rename replaces files outside Windows")
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1 and "appeared meanwhile" in text
    assert _rules(proj).read_text(encoding="utf-8") == "someone else's rules"
    assert not [p for p in (proj / ".claude").iterdir() if p.name.endswith(".tmp")]


def test_round5_fallback_never_writes_or_deletes_the_live_path(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins
    _no_hard_links(monkeypatch)
    monkeypatch.setattr(ci, "_RENAME_IS_EXCLUSIVE", True)
    real_open, real_unlink = builtins.open, ci.os.unlink
    touched: list[str] = []

    def watch_open(path: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
        if Path(path) == _rules(proj) and any(c in mode for c in "wxa"):
            touched.append(f"open {mode}")
        return real_open(path, mode, *a, **k)

    def watch_unlink(path: Any) -> None:
        if Path(path) == _rules(proj):
            touched.append("unlink")
        real_unlink(path)
    monkeypatch.setattr(ci, "open", watch_open, raising=False)
    monkeypatch.setattr(ci.os, "unlink", watch_unlink)
    assert _run(ci.write_starter_rules, project_dir=str(proj))[0] == 0  # Astra round 5: runs on every platform
    assert [r.id for r in parse_policy(_rules(proj).read_text(encoding="utf-8"))] == BUNDLED_IDS
    assert touched == []


def test_round5_without_an_exclusive_publish_it_refuses(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_hard_links(monkeypatch)
    monkeypatch.setattr(ci, "_RENAME_IS_EXCLUSIVE", False)  # no hard links and a replacing rename (not Windows)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 1 and "No rule file was written" in text and "exclusive" in text
    assert not os.path.lexists(_rules(proj))
    assert not [p for p in (proj / ".claude").iterdir() if p.name.endswith(".tmp")]


def test_round4_a_cleanup_failure_is_not_a_failed_write(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def stuck(_p: Any) -> None:
        raise OSError("file in use")
    monkeypatch.setattr(ci.os, "unlink", stuck)
    code, text = _run(ci.write_starter_rules, project_dir=str(proj))
    assert code == 0 and "Wrote" in text and "No rule file was written" not in text
    assert "temporary file" in text and [r.id for r in parse_policy(_rules(proj).read_text(encoding="utf-8"))] == \
        BUNDLED_IDS


def test_round4_reference_describes_always_on_windows() -> None:
    ref = (REPO / "docs" / "AGSL_REFERENCE.md").read_text(encoding="utf-8")
    assert "with no `WHEN TIME` window" not in ref and "excludes part of the day" in ref
