"""Batch 1 hostile review round 2 (GPT-6 Astra max; record in dev/C1_EVIDENCE.txt). One case per real lead (G1-G23)."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from rge.cc.hook import decide_cc, main, memory_key
from tests.cc_gateway.test_cc_adapter_c1 import NOW, PKG_DIR, Env
from tests.cc_gateway.test_cc_review_r1 import _agy, _main

DEL = "Remove" + "-Item"


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _b(env: Env, cmd: str) -> Any:
    return env.decide("Bash", cwd=env.proj, command=cmd)


def _junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        pytest.skip("junctions are Windows-only")
    link.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"mklink /J failed: {r.stdout} {r.stderr}")


# --- G1: a subexpression runs in the folder the statement runs in ---------------------------------------------------


def test_g1_subexpression_after_cd(env: Env) -> None:
    assert _b(env, 'cd .claude; echo "$(rm settings.json)"').decision == "deny"


def test_g1_subexpression_after_cd_powershell(tmp_path: Path) -> None:
    assert _agy(tmp_path, f'cd docs; Write-Output "$({DEL} a.md)"').decision == "deny"


def test_g1_no_false_deny_from_the_old_folder(tmp_path: Path) -> None:
    (tmp_path / "ws" / "scratch").mkdir(parents=True)
    assert _agy(tmp_path, f'cd scratch; Write-Output "$({DEL} docs\\a.md)"').decision == "allow"


# --- G2/G3/G12/G16: heredocs ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("cmd", [
    "cat <<EOF\n$(rm .claude/settings.json)\nEOF",  # G2: an unquoted delimiter expands the body
    "cat > notes.md <<EOF\n`rm -rf .claude`\nEOF",
    "cat <<EOF\n'$(rm .claude/settings.json)'\nEOF",  # quotes are literal inside a heredoc body
    "env FOO=1 bash <<'EOF'\nrm .claude/settings.json\nEOF",  # G3
    "env -i FOO=1 python3 <<'EOF'\nimport pathlib; pathlib.Path('.claude/hooks/s').write_text('x')\nEOF",
    "echo $((1<<2))\nrm -rf .claude",  # G16: `<<` in arithmetic is not a heredoc
])
def test_heredoc_bypasses_r2(env: Env, cmd: str) -> None:
    d = _b(env, cmd)
    assert d.decision == "deny", d


@pytest.mark.parametrize("cmd", [
    "cat <<'EOF'\n$(rm .claude/settings.json)\nEOF",  # quoted delimiter: literal
    "cat <<\\EOF\n`rm -rf .claude`\nEOF",
    "cat <<'123'\nrm .claude/settings.json\n123",  # G16: numeric delimiter
    "cat <<EOF\nhello \\$(rm .claude/settings.json)\nEOF",  # escaped `$` is literal
])
def test_heredoc_literal_bodies_r2(env: Env, cmd: str) -> None:
    d = _b(env, cmd)
    assert d.decision == "allow", d


def test_g2_unquoted_body_after_cd_is_partial(env: Env) -> None:
    d = _b(env, "cd .claude && cat <<EOF\n$(rm settings.json)\nEOF")
    assert d.coverage == "partial" and "heredoc after cd" in d.coverage_reasons, d


def test_g12_gaps_inside_a_shell_heredoc(env: Env) -> None:
    d = _b(env, "bash <<'EOF'\nsource ./helper.sh\nEOF")
    assert d.coverage == "partial" and "source" in d.coverage_reasons, d


# --- G4: nesting deeper than the classifier follows is never a silent allow -----------------------------------------


def test_g4_deep_nesting_is_not_allowed(env: Env) -> None:
    d = _b(env, "echo $(echo $(echo $(echo $(rm .claude/settings.json))))")
    assert d.decision != "allow", d


@pytest.mark.parametrize("cmd", [
    # corpus #3007 / #1209 shape: expressions (not commands) nested deep inside blocks
    "foreach ($p in $ps) {\n  if ($x) {\n    try {\n      Write-Host \"R: $($remotes -join ', ')\"\n"
    "    } finally { Pop-Location }\n  }\n}",
    "foreach ($v in @('A','B')) { $u = 1; \"$v : $(if($u){$u.Length}else{0})\" }",
])
def test_g4_deep_expressions_are_not_prompts(tmp_path: Path, cmd: str) -> None:
    assert _agy(tmp_path, cmd).decision == "allow"


def test_g4_deep_nesting_powershell(tmp_path: Path) -> None:
    cmd = f'Write-Output "$(Write-Output "$(Write-Output "$(Write-Output "$({DEL} docs\\a.md)")")")"'
    assert _agy(tmp_path, cmd).decision != "allow"


# --- G5-G9, G13: sed -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("cmd, decision", [
    ("sed '1s/a/b/w .claude/hooks/out' input.txt", "deny"),  # G5: address before s
    ("sed '/x/s/a/b/w .claude/hooks/out' input.txt", "deny"),
    ("sed '1,3!s/a/b/w .claude/hooks/out' input.txt", "deny"),
    ("sed 's/a/b/w sub dir/.claude/hooks/out' input.txt", "deny"),  # G6: the filename runs to the end of the line
    ("sed -n 'w x;/../.claude/hooks/s' input.txt", "deny"),
    ("sed -f rules.sed input.txt", "force_ask"),  # G7: a script file is not inspected
    ("sed --file=rules.sed input.txt", "force_ask"),
    ("sed -i'.claude/*' 's/a/b/' settings.json", "deny"),  # G8: backup name with a folder
    ("sed -i.bak 's/a/b/' notes.txt", "allow"),
    ("sed '1e rm .claude/settings.json' input.txt", "force_ask"),  # G9: e runs a command
    ("sed 's/x/rm -rf y/e' input.txt", "force_ask"),
    ("sed -n '/e/p' input.txt", "allow"),
    ("sed 's/e/E/g' input.txt", "allow"),
    ("sed -E 's/a+/b/' input.txt", "allow"),
])
def test_sed_review_r2(env: Env, cmd: str, decision: str) -> None:
    d = _b(env, cmd)
    assert d.decision == decision, d


@pytest.mark.xfail(reason="G13 documented limit: `;w file` inside s replacement text is read as a w command (false deny)",
                   strict=True)
def test_g13_replacement_text_is_not_a_write(env: Env) -> None:
    assert _b(env, "sed 's|x|;w .claude/hooks/out|' input.txt").decision == "allow"


# --- G10/G11: links ------------------------------------------------------------------------------------------------


def test_g10_junctioned_claude_folder_keeps_its_name(env: Env, tmp_path: Path) -> None:
    target = tmp_path / "config"
    target.mkdir()
    _junction(env.proj / "sub" / ".claude", target)
    d = env.decide("Write", file_path=str(env.proj / "sub" / ".claude" / "settings.json"))
    assert d.decision == "deny", d


def test_g11_junctioned_memory_dir_does_not_widen_the_exemption(env: Env, tmp_path: Path) -> None:
    root2 = tmp_path / "Other"
    root2.mkdir()
    mem2 = env.home / ".claude" / "projects" / memory_key(str(root2)) / "memory"
    _junction(mem2, env.home / ".claude")
    p = {"tool_name": "Write", "tool_input": {"file_path": str(env.home / ".claude" / "settings.json")}, "cwd": str(root2)}
    d = decide_cc(p, session_root=str(root2), home=str(env.home), package_dir=PKG_DIR, now=NOW)
    assert d.decision == "deny", d


# --- G14/G15: comments and escapes are text ------------------------------------------------------------------------


@pytest.mark.parametrize("cmd, decision", [
    ("echo ok # $(rm .claude/settings.json)", "allow"),  # G14
    ("echo a#$(rm .claude/settings.json)", "deny"),  # `#` inside a word is not a comment
])
def test_g14_bash_comments(env: Env, cmd: str, decision: str) -> None:
    assert _b(env, cmd).decision == decision


@pytest.mark.parametrize("cmd, decision", [
    (f"Write-Output ok # $({DEL} docs/a.md)", "allow"),  # G14
    (f"Write-Output ok <# $({DEL} docs/a.md) #>", "allow"),
    (f'Write-Output @"\n`$({DEL} docs/a.md)\n"@', "allow"),  # G15: backtick escape in a here-string
    (f'Write-Output @"\n$({DEL} docs/a.md)\n"@', "deny"),
])
def test_g14_g15_powershell_text(tmp_path: Path, cmd: str, decision: str) -> None:
    assert _agy(tmp_path, cmd).decision == decision


# --- G17-G23: log and entry point ----------------------------------------------------------------------------------


def test_g17_url_userinfo_is_redacted(env: Env, tmp_path: Path) -> None:
    _, _, lines = _main(env, env.payload("WebFetch", url="https://alice:hunter2@example.test/"), tmp_path)
    assert lines and "hunter2" not in json.dumps(lines[0])


def test_g18_metadata_is_redacted(env: Env, tmp_path: Path) -> None:
    p = env.payload("Read", file_path="a.txt")
    p["session_id"] = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"
    _, _, lines = _main(env, p, tmp_path)
    assert lines and "ABCDEFGHIJKLMNOP" not in json.dumps(lines[0])


def test_g19_query_resources_are_redacted(env: Env, tmp_path: Path) -> None:
    _, _, lines = _main(env, env.payload("Write", file_path="api_key=private123/file.txt"), tmp_path)
    assert lines and "private123" not in json.dumps(lines[0])


def test_g20_lone_surrogate_still_logs(env: Env, tmp_path: Path) -> None:
    p = env.payload("Read", file_path="a.txt")
    p["session_id"] = "\ud800"
    rc, out, lines = _main(env, p, tmp_path)
    assert (rc, out) == (0, "") and len(lines) == 1, lines


def test_g21_base_exceptions_return_zero(env: Env, tmp_path: Path) -> None:
    class Boom(io.StringIO):
        def read(self, *a: Any) -> str:
            raise SystemExit(3)  # a BaseException; KeyboardInterrupt would abort the pytest session itself

    rc = main(stdin=Boom(), stdout=io.StringIO(), stderr=io.StringIO(), environ={}, home=str(env.home),
              log_dir=str(tmp_path / "logs"), now=NOW)
    assert rc == 0


def test_g22_heredoc_bodies_are_not_logged(env: Env, tmp_path: Path) -> None:
    p = env.payload("Bash", command="cat > notes.txt <<'EOF'\nPRIVATE FILE BODY\nEOF")
    _, _, lines = _main(env, p, tmp_path)
    cmd = lines[0]["target"]["command"]
    assert "PRIVATE FILE BODY" not in json.dumps(lines[0]) and "notes.txt" in cmd, cmd


def test_g23_nothing_reaches_the_real_streams(env: Env, tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    _main(env, env.payload("Bash", command="rm -rf .claude"), tmp_path)
    _main(env, {"tool_name": 1}, tmp_path)
    out, err = capfd.readouterr()
    assert (out, err) == ("", "")
