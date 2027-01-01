"""Step B3 S3 (spec RGE_Notes/step_B3_script_targets_spec.md rev 2, R2): a script created in the same command with
literal content by one plain creator is checked from that content instead of always prompting. Anything else keeps
the "written earlier in this command" prompt."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from rge.cc.hook import decide_cc
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY = DOCS_RULES
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

READ = 'print(open("docs/README.md").read())'
WRITE = 'open("docs/README.md", "w").write("x")'


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    for d in ("docs", "out", "tools", ".agents"):
        (w / d).mkdir(parents=True)
    (w / "docs" / "README.md").write_text("hello", encoding="utf-8")
    return w


def _bash(ws: Path, cmd: str) -> Any:
    return decide_cc({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(ws)}, session_root=str(ws),
                     home=str(ws.parent / "home"), package_dir=PKG_DIR, now=NOW, policy_text=POLICY)


def _ps(ws: Path, cmd: str) -> Any:
    payload = {"workspacePaths": [str(ws)],
               "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(ws)}}}
    return decide(payload, POLICY, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


# --- bash heredocs (Claude Code) -------------------------------------------------------------------------------------

BASH_ALLOW = {
    "quoted delimiter, read only": f"cat > tools/q.py <<'EOF'\n{READ}\nEOF\npython tools/q.py",
    "double-quoted delimiter": f'cat > tools/q.py <<"EOF"\n{READ}\nEOF\npython tools/q.py',
    "backslash delimiter": f"cat > tools/q.py <<\\EOF\n{READ}\nEOF\npython tools/q.py",
    "unquoted, nothing to expand": f"cat > tools/q.py <<EOF\n{READ}\nEOF\npython tools/q.py",
    "redirect after the heredoc": f"cat <<'EOF' > tools/q.py\n{READ}\nEOF\npython tools/q.py",
    "tee": f"tee tools/q.py > /dev/null <<'EOF'\n{READ}\nEOF\npython tools/q.py",
    "cd first, then a relative script": "cd tools && cat > q.py <<'EOF'\nprint(open('../docs/README.md').read())\nEOF\n"
                                        "python q.py",
    "python -m": f"cd tools && cat > q.py <<'EOF'\n{READ}\nEOF\npython -m q",
    "bash script, read only": "cat > tools/a.sh <<'EOF'\ncat docs/README.md\nEOF\nbash tools/a.sh",
    "&& chain": f"cat > tools/q.py <<'EOF'\n{READ}\nEOF\npython tools/q.py && echo done",
}

BASH_PROMPT = {  # name -> (command, rule)
    "write found in the content": (f"cat > tools/q.py <<'EOF'\n{WRITE}\nEOF\npython tools/q.py", "ESC-SCRIPT-DOCS"),
    "bash script that deletes": ("cat > tools/a.sh <<'EOF'\nrm docs/README.md\nEOF\nbash tools/a.sh", "ESC-SCRIPT-DOCS"),
    "unquoted with $": (f"cat > tools/q.py <<EOF\n{READ}\nprint('$HOME')\nEOF\npython tools/q.py",
                        "ESC-SCRIPT-UNINSPECTED"),
    "unquoted with backtick": (f"cat > tools/q.py <<EOF\n{READ}\nx = '`id`'\nEOF\npython tools/q.py",
                               "ESC-SCRIPT-UNINSPECTED"),
    "unquoted with backslash": (f"cat > tools/q.py <<EOF\n{READ}\nprint('a\\\\nb')\nEOF\npython tools/q.py",
                                "ESC-SCRIPT-UNINSPECTED"),
    "<<- strips tabs": (f"cat > tools/q.py <<-'EOF'\n{READ}\nEOF\npython tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
    "piped through tr": (f"cat <<'EOF' | tr a-z a-z > tools/q.py\n{READ}\nEOF\npython tools/q.py",
                         "ESC-SCRIPT-UNINSPECTED"),
    "tee -a appends": (f"tee -a tools/q.py <<'EOF'\n{READ}\nEOF\npython tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
    "cat -n numbers lines": (f"cat -n > tools/q.py <<'EOF'\n{READ}\nEOF\npython tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
    "second writer before the run": (f"cat > tools/q.py <<'EOF'\n{READ}\nEOF\n"
                                     "echo 'import os; os.remove(\"docs/README.md\")' >> tools/q.py\npython tools/q.py",
                                     "ESC-SCRIPT-UNINSPECTED"),
    "second writer after the run in a loop": (f"cat > tools/q.py <<'EOF'\n{READ}\nEOF\n"
                                              "for i in 1 2; do python tools/q.py; echo 'x=1' >> tools/q.py; done",
                                              "ESC-SCRIPT-UNINSPECTED"),
    "two heredoc creators": (f"cat > tools/q.py <<'EOF'\n{READ}\nEOF\ncat > tools/q.py <<'EOF'\n{READ}\nEOF\n"
                             "python tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
    "copied, not created": ("cp out/x.py tools/q.py && python tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
    "imports a module written by a copy": (f"cp out/m.py tools/m.py && cat > tools/q.py <<'EOF'\nimport m\n{READ}\nEOF\n"
                                           "python tools/q.py", "ESC-SCRIPT-UNINSPECTED"),
}


@pytest.mark.parametrize("name", list(BASH_ALLOW))
def test_bash_same_command_script_read_only_is_allowed(ws: Path, name: str) -> None:
    d = _bash(ws, BASH_ALLOW[name])
    assert d.decision == "allow", (name, d.decision, d.rule_id, d.detail)


@pytest.mark.parametrize("name", list(BASH_PROMPT))
def test_bash_same_command_script_prompts(ws: Path, name: str) -> None:
    (ws / "out" / "x.py").write_text("print(1)\n", encoding="utf-8")
    (ws / "out" / "m.py").write_text("print(1)\n", encoding="utf-8")
    cmd, rule = BASH_PROMPT[name]
    d = _bash(ws, cmd)
    assert (d.decision, d.rule_id) == ("force_ask", rule), (name, d.decision, d.rule_id, d.detail)


def test_bash_same_command_prompt_names_the_line(ws: Path) -> None:
    d = _bash(ws, f"cat > tools/q.py <<'EOF'\nimport os\n{WRITE}\nEOF\npython tools/q.py")
    assert d.detail == "tools/q.py line 2: docs/README.md written by open()", d.detail


def test_existing_file_overwritten_by_the_heredoc_is_checked_from_the_heredoc(ws: Path) -> None:
    """The file on disk is harmless; the command replaces it before running it."""
    (ws / "tools" / "q.py").write_text("print(1)\n", encoding="utf-8")
    d = _bash(ws, f"cat > tools/q.py <<'EOF'\n{WRITE}\nEOF\npython tools/q.py")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-DOCS")


def test_heredoc_into_docs_is_still_a_docs_write(ws: Path) -> None:
    d = _bash(ws, "cat > docs/q.py <<'EOF'\nprint(1)\nEOF\npython docs/q.py")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


# --- PowerShell literal creators (Antigravity) -----------------------------------------------------------------------

PS_ALLOW = {
    "Set-Content here-string": f"Set-Content tools\\q.py @'\n{READ}\n'@; python tools\\q.py",
    "Set-Content -Value single quoted": f"Set-Content -Path tools\\q.py -Value '{READ}'; python tools\\q.py",
    "Out-File -InputObject": f"Out-File -FilePath tools\\q.py -InputObject '{READ}'; python tools\\q.py",
}

PS_PROMPT = {
    "Set-Content here-string write": (f"Set-Content tools\\q.py @'\n{WRITE}\n'@; python tools\\q.py", "ESC-SCRIPT-DOCS"),
    "double-quoted value expands": ('$d = "docs"; Set-Content tools\\q.py "print(open(\'$d/README.md\').read())"; '
                                    "python tools\\q.py", "ESC-SCRIPT-UNINSPECTED"),
    "expandable here-string": (f'Set-Content tools\\q.py @"\n{READ}\n"@; python tools\\q.py', "ESC-SCRIPT-UNINSPECTED"),
    "Add-Content appends": (f"Add-Content tools\\q.py '{READ}'; python tools\\q.py", "ESC-SCRIPT-UNINSPECTED"),
    "two writers": (f"Set-Content tools\\q.py '{READ}'; Add-Content tools\\q.py 'import os'; python tools\\q.py",
                    "ESC-SCRIPT-UNINSPECTED"),
    "value from a variable": (f"$c = '{READ}'; Set-Content tools\\q.py $c; python tools\\q.py", "ESC-SCRIPT-UNINSPECTED"),
}


@pytest.mark.parametrize("name", list(PS_ALLOW))
def test_ps_same_command_script_read_only_is_allowed(ws: Path, name: str) -> None:
    d = _ps(ws, PS_ALLOW[name])
    assert d.decision == "allow", (name, d.decision, d.rule_id, d.detail)


@pytest.mark.parametrize("name", list(PS_PROMPT))
def test_ps_same_command_script_prompts(ws: Path, name: str) -> None:
    cmd, rule = PS_PROMPT[name]
    d = _ps(ws, cmd)
    assert (d.decision, d.rule_id) == ("force_ask", rule), (name, d.decision, d.rule_id, d.detail)
