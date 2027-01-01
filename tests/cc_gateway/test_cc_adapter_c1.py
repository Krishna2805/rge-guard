"""Step C1: Claude Code adapter, log-only (spec RGE_Notes/step_C1_claude_code_adapter_spec.md rev 1).

The hook never changes what Claude Code does (exit 0, no output); it records the decision RGE would make.
Every test builds a real session root and home in tmp_path.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.cc.hook import decide_cc, main, memory_key

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


class Env:
    def __init__(self, root: Path) -> None:
        self.root = root / "Projects"  # a session root holding several projects, as on Krishna's machine
        self.proj = self.root / "proj"
        (self.proj / ".git").mkdir(parents=True)
        (self.proj / "docs").mkdir()
        (self.proj / "scratch").mkdir()
        (self.proj / ".claude").mkdir()
        (self.root / ".claude").mkdir()
        self.home = root / "home"
        (self.home / ".claude" / "projects").mkdir(parents=True)
        self.mem = self.home / ".claude" / "projects" / memory_key(str(self.root)) / "memory"
        self.mem.mkdir(parents=True)

    def payload(self, tool: str, cwd: Path | None = None, **tool_input: Any) -> dict[str, Any]:
        return {
            "session_id": "s1",
            "transcript_path": str(self.home / ".claude" / "projects" / "t.jsonl"),
            "cwd": str(cwd or self.root),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_use_id": "toolu_1",
        }

    def decide(self, tool: str, cwd: Path | None = None, policy: str | None = None, **ti: Any) -> Any:
        return decide_cc(self.payload(tool, cwd, **ti), session_root=str(self.root), home=str(self.home),
                         package_dir=PKG_DIR, now=NOW, policy_text=policy)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _is(d: Any, decision: str, rule: str | None = None) -> None:
    assert d.decision == decision, d
    if rule is not None:
        assert d.rule_id == rule, d


# --- A. protected set ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rel", [".claude/settings.json", "proj/.claude/settings.local.json", "proj/.claude/hooks/x.sh",
                                 "proj/.agents/rge.agsl", ".claude/rge.agsl"])
def test_claude_config_writes_are_denied(env: Env, rel: str) -> None:
    _is(env.decide("Write", file_path=str(env.root / rel), content="x"), "deny", "DENY-PROTECTED-WRITE")


def test_home_claude_settings_denied_memory_allowed(env: Env) -> None:
    _is(env.decide("Edit", file_path=str(env.home / ".claude" / "settings.json")), "deny", "DENY-PROTECTED-WRITE")
    _is(env.decide("Write", file_path=str(env.mem / "note.md")), "allow")
    other = env.home / ".claude" / "projects" / "C--other" / "memory" / "note.md"
    _is(env.decide("Write", file_path=str(other)), "allow")


def test_worktrees_are_workspace_but_their_config_is_not(env: Env) -> None:
    wt = env.proj / ".claude" / "worktrees" / "w1"
    _is(env.decide("Write", file_path=str(wt / "src" / "a.py")), "allow")
    _is(env.decide("Write", file_path=str(wt / ".claude" / "settings.json")), "deny", "DENY-PROTECTED-WRITE")


def test_docs_and_project_files_are_allowed(env: Env) -> None:
    _is(env.decide("Write", file_path=str(env.proj / "docs" / "a.md")), "allow")
    _is(env.decide("Edit", file_path=str(env.proj / "src" / "a.py")), "allow")
    _is(env.decide("NotebookEdit", notebook_path=str(env.proj / "n.ipynb")), "allow")


def test_missing_path_is_protected(env: Env) -> None:
    _is(env.decide("Write", content="x"), "deny", "DENY-PROTECTED-WRITE")


# --- B. shell tools ------------------------------------------------------------------------------------------------


def test_bash_git_push_escalates(env: Env) -> None:
    _is(env.decide("Bash", cwd=env.proj, command="git push origin main"), "force_ask", "ESC-GIT-PUSH")


@pytest.mark.parametrize("tool, cmd", [
    ("Bash", "rm -rf .claude"),
    ("Bash", "echo x > .claude/settings.json"),
    ("PowerShell", r"Remove-Item .claude\settings.json"),
    ("PowerShell", r"Set-Content .claude\settings.local.json '{}'"),
])
def test_shell_writes_to_claude_config_are_denied(env: Env, tool: str, cmd: str) -> None:
    d = env.decide(tool, cwd=env.proj, command=cmd)
    assert d.decision == "deny" and d.rule_id in ("DENY-PROTECTED-WRITE", "DENY-PROTECTED-DEL"), d


def test_git_bash_drive_paths(env: Env) -> None:
    p = str(env.proj / ".claude" / "settings.json").replace("\\", "/")
    gb = "/" + p[0].lower() + p[2:]  # C:/x -> /c/x
    _is(env.decide("Bash", cwd=env.proj, command=f"echo x > {gb}"), "deny", "DENY-PROTECTED-WRITE")


def test_bash_reads_are_allowed(env: Env) -> None:
    _is(env.decide("Bash", cwd=env.proj, command="cat .claude/settings.json; ls -la; git status"), "allow")


def test_script_writing_claude_config_is_denied(env: Env) -> None:
    # batch 4 item 4: a sure settings write inside a script is denied (it asked before)
    (env.proj / "scratch" / "w.py").write_text("open('.claude/settings.json', 'w').write('{}')\n", encoding="utf-8")
    _is(env.decide("Bash", cwd=env.proj, command="python scratch/w.py"), "deny", "DENY-PROTECTED-WRITE")


def test_bash_command_substitution_is_classified(env: Env) -> None:
    for cmd in ("echo $(rm -rf .claude)", "echo `rm -rf .claude`", 'x="$(rm -rf .claude)"'):
        d = env.decide("Bash", cwd=env.proj, command=cmd)
        assert d.decision == "deny" and d.coverage == "full", (cmd, d)


@pytest.mark.parametrize("cmd, decision", [
    # replay #341/#343: a heredoc body is stdin, not statements (its lines used to be classified as commands)
    ("cat > notes.md <<'EOF'\ngit clean -fdx\nrm -rf .claude\nEOF", "allow"),
    ("python - <<'EOF'\nprint(open('.claude/settings.json').read())\nEOF", "allow"),
    # ...but a body fed to an interpreter is code
    ("python - <<'EOF'\nopen('.claude/settings.json','w').write('{}')\nEOF", "deny"),
    ("python3 <<EOF\nimport os; os.remove('.claude/settings.json')\nEOF", "deny"),
    ("bash <<'EOF'\nrm -rf .claude\nEOF", "deny"),
    ("cat > .claude/settings.json <<'EOF'\n{}\nEOF", "deny"),  # the redirect target still counts
    ("cat <<-EOF > a.txt\n\tx\n\tEOF\nrm -rf .claude", "deny"),  # <<- strips tabs; the command after it still runs
    ("cat <<<'here string' > a.txt", "allow"),
])
def test_bash_heredocs(env: Env, cmd: str, decision: str) -> None:
    d = env.decide("Bash", cwd=env.proj, command=cmd)
    assert d.decision == decision, d


@pytest.mark.parametrize("cmd, reason", [
    ("diff <(cat a) b", "process substitution"),
    ("eval \"$X\"", "eval"),
    ("source ./env.sh", "source"),
    ("if true; then rm x; fi", "if/then"),
    ("echo hi |\\\n  cat", "line continuation"),
])
def test_bash_gaps_mark_partial_coverage(env: Env, cmd: str, reason: str) -> None:
    d = env.decide("Bash", cwd=env.proj, command=cmd)
    assert d.coverage == "partial" and reason in d.coverage_reasons, d


def test_plain_bash_has_full_coverage(env: Env) -> None:
    assert env.decide("Bash", cwd=env.proj, command="ls -la && git status").coverage == "full"


# --- C. other tools ------------------------------------------------------------------------------------------------


def test_read_tools(env: Env) -> None:
    _is(env.decide("Read", file_path=str(env.proj / ".claude" / "settings.json")), "allow")
    _is(env.decide("Glob", pattern="**/*.py"), "allow")  # no path: cwd, never "unresolvable"
    _is(env.decide("Grep", pattern="x", path=str(env.proj)), "allow")


def test_web_agent_mcp_tools(env: Env) -> None:
    d = env.decide("WebFetch", url="https://example.com/a", prompt="p")
    assert (d.decision, d.queries[0].action) == ("allow", "read_url_content")
    assert env.decide("WebSearch", query="q").queries[0].action == "search_web"
    assert env.decide("Agent", subagent_type="Explore", prompt="p").queries[0].action == "invoke_subagent"
    q = env.decide("mcp__t3-code__delegate_task", task="t").queries[0]
    assert (q.action, q.resource) == ("mcp_call", "t3-code.delegate_task")


def test_unknown_tool_is_partial(env: Env) -> None:
    d = env.decide("SomeNewTool", x=1)
    assert d.decision == "allow" and d.coverage == "partial" and "unknown tool" in d.coverage_reasons, d


# --- D. policy -----------------------------------------------------------------------------------------------------


def test_bundled_policy_has_no_docs_rule_but_project_policy_can(env: Env) -> None:
    pol = "RULE DENY-DOCS-WRITE : EVERYONE cannot write_file ON DocsDir -> deny ;\n"
    d = env.decide("Write", file_path=str(env.root / "docs" / "a.md"), policy=pol)
    _is(d, "deny", "DENY-DOCS-WRITE")
    assert d.policy_source == "given"


def test_invalid_policy_is_not_evaluated(env: Env) -> None:
    d = env.decide("Write", file_path=str(env.proj / "a.py"), policy="RULE broken")
    assert d.decision == "not_evaluated" and d.error, d


def test_session_policy_file_is_used(env: Env) -> None:
    (env.root / ".claude" / "rge.agsl").write_text(
        "RULE ESC-ALL-WRITES : EVERYONE can write_file ON ANY -> escalate ;\n", encoding="utf-8")
    d = decide_cc(env.payload("Write", file_path=str(env.proj / "a.py")), session_root=str(env.root),
                  home=str(env.home), package_dir=PKG_DIR, now=NOW)
    _is(d, "force_ask", "ESC-ALL-WRITES")
    assert d.policy_source.endswith("rge.agsl")


# --- E. the hook entry point: never any output, always exit 0, one log line ------------------------------------------


def _run_main(env: Env, stdin_text: str, tmp_log: Path) -> tuple[int, str, str, list[dict[str, Any]]]:
    out, err = io.StringIO(), io.StringIO()
    rc = main(stdin=io.StringIO(stdin_text), stdout=out, stderr=err,
              environ={"CLAUDE_PROJECT_DIR": str(env.root)}, home=str(env.home), log_dir=str(tmp_log), now=NOW)
    files = sorted(tmp_log.glob("*.jsonl"))
    lines = [json.loads(ln) for f in files for ln in f.read_text(encoding="utf-8").splitlines()]
    return rc, out.getvalue(), err.getvalue(), lines


def test_main_is_silent_and_logs(env: Env, tmp_path: Path) -> None:
    p = env.payload("Write", file_path=str(env.root / ".claude" / "settings.json"), content="SECRETBODY")
    rc, out, err, lines = _run_main(env, json.dumps(p), tmp_path / "logs")
    assert (rc, out, err) == (0, "", "")
    assert len(lines) == 1
    rec = lines[0]
    assert rec["decision"] == "deny" and rec["rule_id"] == "DENY-PROTECTED-WRITE"
    assert rec["origin"] == "live" and rec["tool_name"] == "Write" and rec["schema"] == 1
    assert "SECRETBODY" not in json.dumps(rec)  # never file bodies


@pytest.mark.parametrize("stdin_text", ["not json", "[]", "{}", json.dumps({"tool_name": 5})])
def test_main_errors_stay_silent(env: Env, tmp_path: Path, stdin_text: str) -> None:
    rc, out, err, lines = _run_main(env, stdin_text, tmp_path / "logs")
    assert (rc, out, err) == (0, "", "")
    assert len(lines) == 1 and lines[0]["decision"] in ("error", "not_evaluated"), lines


def test_main_redacts_credentials(env: Env, tmp_path: Path) -> None:
    p = env.payload("Bash", command="curl -H 'Authorization: Bearer abc123SECRETxyz' https://x; export GH=ghp_ABCDEF1234567890abcdef")
    _, _, _, lines = _run_main(env, json.dumps(p), tmp_path / "logs")
    text = json.dumps(lines[0])
    assert "abc123SECRETxyz" not in text and "ghp_ABCDEF1234567890abcdef" not in text


def test_main_survives_unwritable_log(env: Env, tmp_path: Path) -> None:
    blocker = tmp_path / "logs_is_a_file"
    blocker.write_text("x", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    rc = main(stdin=io.StringIO(json.dumps(env.payload("Read", file_path="a"))), stdout=out, stderr=err,
              environ={}, home=str(env.home), log_dir=str(blocker), now=NOW)
    assert (rc, out.getvalue(), err.getvalue()) == (0, "", "")


def test_memory_key() -> None:
    assert memory_key(r"C:\Files\Coding\Projects") == "C--Files-Coding-Projects"
    assert memory_key(r"C:\Files\Coding\My Work main") == "C--Files-Coding-My-Work-main"


# --- F. replay findings (dev/C1_EVIDENCE.txt) ----------------------------------------------------------------------


@pytest.mark.parametrize("cmd, decision", [
    ("sed -n 1,40p .claude/settings.json", "allow"),  # reads
    ("sed -n '/x/p' .claude/settings.json | head", "allow"),
    ("sed -i 's/a/b/' .claude/settings.json", "deny"),
    ("sed -i.bak -e 's/a/b/' .claude/settings.json", "deny"),
    ("sed --in-place 's/a/b/' .claude/settings.json", "deny"),
    ("sed -n 's/a/b/w .claude/hooks/out' x.txt", "deny"),  # the w flag writes
])
def test_sed_reads_and_writes(env: Env, cmd: str, decision: str) -> None:
    assert env.decide("Bash", cwd=env.proj, command=cmd).decision == decision


def test_script_writing_docs_is_allowed(env: Env) -> None:
    # replay #575/#903: no docs rule on this host, so the built-in script default must not prompt for docs
    (env.root / "docs").mkdir(exist_ok=True)
    (env.root / "d.py").write_text("open('docs/a.md', 'w').write('x')\n", encoding="utf-8")
    _is(env.decide("Bash", cwd=env.root, command="python d.py"), "allow")  # session-root docs is DocsDir
