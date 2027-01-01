"""C1 hostile review round 1 (Gemini 4 Hydrogen xhigh; record in dev/C1_EVIDENCE.txt). One case per real lead."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from rge.cc.hook import main
from tests.cc_gateway.test_cc_adapter_c1 import NOW, PKG_DIR, Env
from tests.docs_rules import DOCS_RULES

DEL = "Remove" + "-Item"


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _b(env: Env, cmd: str, cwd: Path | None = None) -> Any:
    return env.decide("Bash", cwd=cwd or env.proj, command=cmd)


# --- paths ---------------------------------------------------------------------------------------------------------


def test_h1_protected_name_under_docs(env: Env) -> None:
    assert env.decide("Write", file_path=str(env.root / "docs" / ".claude" / "settings.json")).decision == "deny"


def test_h2_worktree_under_the_session_root(env: Env) -> None:
    wt = env.root / ".claude" / "worktrees" / "w1"
    assert env.decide("Write", file_path=str(wt / "src" / "a.py")).decision == "allow"
    assert env.decide("Write", file_path=str(env.root / ".claude" / "settings.json")).decision == "deny"


def test_h3_the_claude_folder_of_a_worktree(env: Env) -> None:
    assert env.decide("Write", file_path=str(env.proj / ".claude" / "worktrees" / "w" / ".claude" / "settings.json")).decision == "deny"


def test_h27_bundled_policy_allows_session_root_docs(env: Env) -> None:
    assert env.decide("Write", file_path=str(env.root / "docs" / "a.md")).decision == "allow"


# --- heredocs ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("cmd", [
    'echo "<<EOF"\nrm -rf .claude',  # H4: `<<` in quotes is text
    "echo x # <<EOF\nrm -rf .claude",  # ... and in a comment
    "FOO=1 bash <<EOF\nrm -rf .claude\nEOF",  # H6: env prefix
    "uv run python <<EOF\nimport pathlib; pathlib.Path('.claude','hooks','s').write_text('x')\nEOF",  # H6: runner
    "python3 <<\\EOF\nimport pathlib; pathlib.Path('.claude/hooks/s').write_text('x')\nEOF",  # H7: <<\EOF
    "cat <<EOF | bash\nrm -rf .claude\nEOF",  # H8: piped into a shell
    "bash -lc 'rm -rf .claude/settings.json'",  # H13: combined switch
    "bash -ec 'rm -rf .claude'",
])
def test_heredoc_and_wrapper_bypasses(env: Env, cmd: str) -> None:
    d = _b(env, cmd)
    assert d.decision == "deny", d


def test_h7_escaped_delimiter_body_is_data(env: Env) -> None:
    assert _b(env, "cat <<\\EOF > notes.md\nrm -rf .claude\nEOF").decision == "allow"


def test_h5_heredoc_after_cd_is_partial(env: Env) -> None:
    d = _b(env, "cd .claude && bash <<EOF\nrm -f settings.json\nEOF")
    assert d.coverage == "partial" and "heredoc after cd" in d.coverage_reasons, d


def test_h15_heredoc_prose_is_not_a_gap(env: Env) -> None:
    d = _b(env, "cat > notes.md <<'EOF'\nPlease do this, then save.\nEOF")
    assert d.decision == "allow" and d.coverage == "full", d


@pytest.mark.parametrize("cmd, reason", [
    ("bash <<< 'rm -rf .claude'", "here-string"),  # H14
    ("echo 'rm -rf .claude' | bash", "pipe into a shell"),
    ("{ ls; rm -rf x; }", "subshell or group"),
    ("(cd sub && make)", "subshell or group"),
])
def test_h14_more_gaps_are_partial(env: Env, cmd: str, reason: str) -> None:
    d = _b(env, cmd)
    assert d.coverage == "partial" and reason in d.coverage_reasons, d


# --- subexpressions (bash here; PowerShell cases run through the Antigravity hook below) ---------------------------


@pytest.mark.parametrize("cmd", [
    "echo $('rm' -rf .claude)",  # H9: quoted command name is still a command
    "echo $( (rm -rf .claude) )",
    "echo $(! rm -rf .claude)",
    "echo $'a\\'' \"$(rm -rf .claude)\"",  # H10: ANSI-C quoting
])
def test_bash_subexpression_bypasses(env: Env, cmd: str) -> None:
    d = _b(env, cmd)
    assert d.decision == "deny", d


def _agy(tmp_path: Path, cmd: str) -> Any:
    ws = tmp_path / "ws"
    (ws / "docs").mkdir(parents=True, exist_ok=True)
    policy = DOCS_RULES
    payload = {"workspacePaths": [str(ws)], "artifactDirectoryPath": str(tmp_path / "h" / ".gemini" / "antigravity" / "brain" / "c"),
               "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(ws)}}}
    return decide(payload, policy, NOW, home=str(tmp_path / "h"), package_dir=PKG_DIR)


@pytest.mark.parametrize("cmd, decision", [
    ("Write-Output @('a', (" + DEL + r" docs\a.md))", "deny"),  # H9 (PowerShell array with a command)
    ('Write-Output "C:\\dir\\" \'$(' + DEL + r" docs\a.md)'", "allow"),  # H11: backslash is not an escape in PS
    ('Write-Output @"\n"\n\'$(' + DEL + r' docs\a.md)' + "'\n\"@", "deny"),  # H11: @"..."@ expands $(...)
    ('Write-Output "$(Write-Host "x`")")"; Write-Output \'$(' + DEL + r" docs\a.md)'", "allow"),  # H12
])
def test_powershell_subexpression_quoting(tmp_path: Path, cmd: str, decision: str) -> None:
    d = _agy(tmp_path, cmd)
    assert d.decision == decision, d


# --- sed -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("cmd, decision", [
    ("sed -i -es/a/b/ .claude/settings.json", "deny"),  # H16: attached -e
    ('sed "-i" s/a/b/ .claude/settings.json', "deny"),  # H17: quoted flag
    ("sed -n 's/a/b/w.claude/settings.json' x.txt", "deny"),  # H18: no space after w
    ("sed -n 's|a|b|w .claude/settings.json' x.txt", "deny"),  # H18: other delimiter
    ("sed -n '/w /p' .claude/settings.json", "allow"),  # H18: `w ` inside a regex is not a write
    ("sed -i 's/a/b/w .claude/settings.json' x.txt", "deny"),  # H19: w target with -i
    ("sed -n 's/a/b/w out.txt' .claude/settings.json", "allow"),  # H20: input file is only read
    ("sed -n '1,5w .claude/hooks/out' x.txt", "deny"),  # w command with an address
])
def test_sed_review_cases(env: Env, cmd: str, decision: str) -> None:
    assert _b(env, cmd).decision == decision


# --- log and entry point -------------------------------------------------------------------------------------------


def _main(env: Env, payload: Any, tmp_path: Path, environ: dict[str, str] | None = None) -> tuple[int, str, list[dict]]:
    out, err = io.StringIO(), io.StringIO()
    log = tmp_path / "logs"
    rc = main(stdin=io.StringIO(json.dumps(payload)), stdout=out, stderr=err,
              environ=environ if environ is not None else {"CLAUDE_PROJECT_DIR": str(env.root)},
              home=str(env.home), log_dir=str(log), now=NOW)
    lines = [json.loads(ln) for f in sorted(log.glob("*.jsonl")) for ln in f.read_text(encoding="utf-8").splitlines()]
    return rc, out.getvalue() + err.getvalue(), lines


def test_h21_quoted_secrets_are_redacted(env: Env, tmp_path: Path) -> None:
    p = env.payload("Bash", command="export API_KEY=\"mysecret123\"; PASSWORD='hunter2' ./run")
    _, _, lines = _main(env, p, tmp_path)
    text = json.dumps(lines[0])
    assert "mysecret123" not in text and "hunter2" not in text


def test_h22_logged_queries_are_redacted(env: Env, tmp_path: Path) -> None:
    p = env.payload("Write", file_path=str(env.proj / "sk-ABCDEF1234567890abcdef"))
    _, _, lines = _main(env, p, tmp_path)
    assert "abcdef1234567890" not in json.dumps(lines[0]).lower()


def test_h23_undecodable_policy_is_not_evaluated(env: Env, tmp_path: Path) -> None:
    (env.root / ".claude" / "rge.agsl").write_bytes(b"\xff\xfe RULE")
    rc, out, lines = _main(env, env.payload("Read", file_path="a"), tmp_path)
    assert (rc, out) == (0, "") and lines and lines[0]["decision"] == "not_evaluated", lines


def test_h24_blank_cwd_does_not_disable_protection(env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(env.root)
    p = {"tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json"}, "cwd": "   "}
    rc, out, lines = _main(env, p, tmp_path, environ={})
    assert (rc, out) == (0, "") and lines[0]["decision"] == "deny", lines
