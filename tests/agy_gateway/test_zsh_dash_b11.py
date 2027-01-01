"""Item 11: `zsh` and `dash` are shells like `bash` and `sh` (found by the dead-code cross-check, 2026-12-14).

Before: `zsh -c 'git push'` was allowed where `bash -c` asks, a read through `zsh -c` was denied by the mention
fallback, a script run with `zsh`/`dash` was never read, and a recursive delete through them did not ask on Claude
Code. Now every zsh/dash form must decide exactly like the same `sh` form, on both hosts. Their commands are read
with the bash parser (dash is a POSIX subset of it; zsh's command syntax is close enough for what RGE classifies).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
PKG = r"C:\pkg\rge"

# {sh} is replaced by the shell name; each must decide like the `sh` form.
TEMPLATES = [
    "{sh} -c 'rm docs/README.md'",
    "{sh} -c 'git push'",
    "{sh} -c 'git clean -fdx'",
    "{sh} -c 'cat .agents/rge.agsl'",
    "{sh} -c 'cat .claude/settings.json'",
    "{sh} -c 'echo x > .agents/rge.agsl'",
    "{sh} -c 'echo x > .claude/settings.json'",
    "{sh} -c 'echo x > .agents/skills/a/SKILL.md'",
    "{sh} -c 'rm -rf build'",
    "{sh} -c 'echo hi'",
    "{sh} -c \"eval $x\"",
    "{sh} tools/w.sh",
    "{sh} tools/p.sh",
    "{sh} tools/r.sh",
    "{sh} -e tools/w.sh",
    "{sh} -n tools/w.sh",
    "{sh} tools/w.sh -c x",
    "echo 'git push' | {sh}",
    "echo 'git push' | {sh} -s",
    "printf 'rm docs/README.md' | {sh}",
    "{sh} -lc 'git push'",
    "{sh} -ec 'git push'",
    "{sh} -o pipefail -c 'git push'",
    "/bin/{sh} -c 'git push'",
    "/usr/bin/{sh} -c 'rm -f .claude/settings.json'",
    "{sh}.exe -c 'git push'",
    "{sh} -c 'git push' > .agents/out.txt",
    "{sh} -c 'cd docs && rm README.md'",
    "{sh} -c 'echo $0 $1' name arg",
    "uv run {sh} -c 'git push'",
    "bash -c \"{sh} -c 'git push'\"",
    "{sh} -c \"bash -c 'git push'\"",
    "{sh} -c 'rm -rf .agents/skills/x'",
    "cd docs; {sh} -c 'rm README.md'",
    "{sh} <<'EOF'\nrm docs/README.md\nEOF",
    "{sh} <<'EOF'\ngit push\nEOF",
]
SHELLS = ["zsh", "dash"]


@pytest.fixture(scope="module")
def ws(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("b11") / "proj"
    for d in ("docs", "tools", ".claude/hooks", ".agents/skills/x", "build"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "docs" / "README.md").write_text("x", encoding="utf-8")
    (root / "tools" / "w.sh").write_text("#!/bin/sh\necho hi\nrm docs/README.md\n", encoding="utf-8")
    (root / "tools" / "p.sh").write_text("#!/bin/sh\nrm -f .claude/settings.json\n", encoding="utf-8")
    (root / "tools" / "r.sh").write_text("#!/bin/sh\ncat docs/README.md\n", encoding="utf-8")
    (root / "tools" / "w.zsh").write_text("#!/bin/zsh\nrm docs/README.md\n", encoding="utf-8")
    return root


def _home(ws: Path) -> str:
    return str(ws.parent / "home")


def _agy(ws: Path, command: str) -> Any:
    w = str(ws).replace("\\", "/")
    payload = {"workspacePaths": [w], "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": w}}}
    return decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home=_home(ws), package_dir=PKG)


def _cc(ws: Path, command: str) -> Any:
    w = str(ws).replace("\\", "/")
    return decide_cc({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": w}, session_root=w,
                     home=_home(ws), package_dir=PKG, now=NOW)


def _key(d: Any, shell: str) -> tuple[Any, ...]:
    """Everything a host reports about one call (the texts never name the shell). Round 2 (Astra): for Claude Code
    this includes the detail and the coverage, and an error or not_evaluated result is never a match."""
    assert d.decision not in ("error", "not_evaluated"), d
    if hasattr(d, "coverage"):  # Claude Code
        return d.decision, d.rule_id, d.detail, d.coverage, tuple(d.coverage_reasons)
    return d.decision, d.rule_id, d.reason or "", getattr(d, "detail", "")


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("template", TEMPLATES)
def test_antigravity_decides_like_sh(ws: Path, template: str, shell: str) -> None:
    assert _key(_agy(ws, template.format(sh=shell)), shell) == _key(_agy(ws, template.format(sh="sh")), "sh")


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("template", TEMPLATES)
def test_claude_code_decides_like_sh(ws: Path, template: str, shell: str) -> None:
    assert _key(_cc(ws, template.format(sh=shell)), shell) == _key(_cc(ws, template.format(sh="sh")), "sh")


# --- the cases the task names, stated directly -------------------------------------------------------------------------

@pytest.mark.parametrize("shell", SHELLS)
def test_git_push_through_zsh_or_dash_asks(ws: Path, shell: str) -> None:
    for d in (_agy(ws, f"{shell} -c 'git push'"), _cc(ws, f"{shell} -c 'git push'")):
        assert d.decision == "force_ask", d


@pytest.mark.parametrize("shell", SHELLS)
def test_a_read_through_zsh_or_dash_is_allowed(ws: Path, shell: str) -> None:
    assert _agy(ws, f"{shell} -c 'cat .agents/rge.agsl'").decision == "allow"
    assert _cc(ws, f"{shell} -c 'cat .claude/settings.json'").decision == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_delete_through_zsh_or_dash_names_the_delete_rule(ws: Path, shell: str) -> None:
    d = _agy(ws, f"{shell} -c 'rm docs/README.md'")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-DEL")
    c = _cc(ws, f"{shell} -c 'rm -f .claude/settings.json'")
    assert c.decision == "deny" and "DENY-PROTECTED-DEL" in str(_key(c, shell)[1])


@pytest.mark.parametrize("shell", SHELLS)
def test_a_script_run_with_zsh_or_dash_is_read(ws: Path, shell: str) -> None:
    d = _agy(ws, f"{shell} tools/w.sh")
    assert d.decision == "force_ask" and d.rule_id == "ESC-SCRIPT-DOCS" and "line 3" in d.reason, d
    c = _cc(ws, f"{shell} tools/p.sh")
    assert c.decision == "deny", c


@pytest.mark.parametrize("shell", SHELLS)
def test_recursive_delete_through_zsh_or_dash_asks_on_claude_code(ws: Path, shell: str) -> None:
    c = _cc(ws, f"{shell} -c 'rm -rf build'")
    assert c.decision == "force_ask" and "ESC-RECURSIVE-DEL" in str(_key(c, shell)[1]), c


def test_a_zsh_script_file_is_read_like_a_shell_script(ws: Path) -> None:
    d = _agy(ws, "zsh tools/w.zsh")
    assert d.decision == "force_ask" and d.rule_id == "ESC-SCRIPT-DOCS" and "line 2" in d.reason, d
    assert _key(_agy(ws, "./tools/w.zsh"), "zsh")[:2] == _key(_agy(ws, "./tools/w.sh"), "sh")[:2]


# --- force-overwrite redirects (found while probing zsh; `>|` was a bypass in plain bash too) -------------------------

# `>|` overwrites its target in bash, sh, dash and zsh (POSIX noclobber override).
PORTABLE_CLOBBER = ["echo x >| {t}", "echo x >|{t}", "echo x 1>| {t}", "echo x 2>| {t}", "echo x | cat >| {t}",
                    "true >| {t} && echo ok"]
# zsh only. In bash, sh and dash `>!` writes a file named `!...` instead, and `>>|` / `&>|` are syntax errors (the
# command does not run); RGE reads all of them as writing the named target as well, so a write is never missed.
ZSH_CLOBBER = ["echo x >! {t}", "echo x >!{t}", "echo x >>! {t}", "echo x >>| {t}", "echo x &>! {t}",
               "echo x &>| {t}"]


@pytest.mark.parametrize("shell", ["bash", "sh", "zsh", "dash"])
@pytest.mark.parametrize("form", PORTABLE_CLOBBER)
def test_portable_force_overwrite_writes_its_target_antigravity(ws: Path, form: str, shell: str) -> None:
    d = _agy(ws, f"{shell} -c '{form.format(t='docs/a.md')}'")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


@pytest.mark.parametrize("form", ZSH_CLOBBER)
def test_zsh_force_overwrite_writes_its_target_antigravity(ws: Path, form: str) -> None:
    d = _agy(ws, f"zsh -c '{form.format(t='docs/a.md')}'")
    assert (d.decision, d.rule_id) == ("deny", "DENY-DOCS-WRITE"), d


@pytest.mark.parametrize("form", PORTABLE_CLOBBER + ZSH_CLOBBER)
def test_force_overwrite_writes_its_target_claude_code(ws: Path, form: str) -> None:
    c = _cc(ws, form.format(t=".claude/hooks/a.md"))
    assert (c.decision, c.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), c


def _targets(text: str, dialect: str) -> list[str]:
    from rge.agy.adapter import _DIALECT, _extract_redirects, _tokenize_statement

    tok = _DIALECT.set(dialect)
    try:
        return _extract_redirects(_tokenize_statement(text))[0]
    finally:
        _DIALECT.reset(tok)


@pytest.mark.parametrize("text,dialect,expected", [
    ("echo x >| a.md", "bash", ["a.md"]),
    ("echo x >>|a.md", "bash", ["a.md"]),
    ("echo x 2>| a.md", "bash", ["a.md"]),
    # bash/sh/dash write a file named `!` (spaced) or `!a.md` (attached); zsh writes a.md: both are kept
    ("echo x >! a.md", "bash", ["!", "a.md"]),
    ("echo x >!a.md", "bash", ["!a.md", "a.md"]),
    ("echo x >>! a.md", "bash", ["!", "a.md"]),
    ("echo x >&! a.md", "bash", ["!", "a.md"]),  # zsh: stdout and stderr, overwrite
    ("echo x >&| a.md", "bash", ["a.md"]),
    # cmd: `>!a!\x` is a delayed-expansion variable; PowerShell: `>!x` is a file named `!x`
    ("set x=1>!a!\\guide.md", "cmd", ["!a!\\guide.md"]),
    ("echo x >!a.md", "ps", ["!a.md"]),
    ("echo x > a.md", "ps", ["a.md"]),
])
def test_redirect_destinations_per_dialect(text: str, dialect: str, expected: list[str]) -> None:
    assert _targets(text, dialect) == expected


def test_a_bash_bang_file_in_a_protected_folder_is_still_seen(ws: Path) -> None:
    # bash writes `.claude/hooks/!`; RGE must not look only at the zsh reading (/tmp/a)
    c = _cc(ws, "cd .claude/hooks && echo x >! /tmp/a")
    assert (c.decision, c.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), c


@pytest.mark.parametrize("command,dialect,statements", [
    ("echo x >| a.md", "bash", 1),
    ("echo x \\>| cat", "bash", 2),  # an escaped `>` is text: the `|` is a pipe
    ("echo x \\\\>| a.md", "bash", 1),  # an even number of backslashes: a literal `\\`, then a real `>|`
    ("echo x >&| a.md", "bash", 1),
    ("echo `>| rm a.md", "ps", 2),
    ("echo x >| a.md", "ps", 2),  # not an operator in PowerShell (a parse error there; nothing runs)
    ("echo ^>| more", "cmd", 2),  # cmd: `^>` is a literal `>`, then a pipe
    ("git log | tee log.txt", "bash", 2),
    ("echo 'a >| b'", "bash", 1),
])
def test_statement_split_around_force_overwrite(command: str, dialect: str, statements: int) -> None:
    from rge.agy.adapter import _DIALECT, _split_statements

    tok = _DIALECT.set(dialect)
    try:
        assert len(_split_statements(command)) == statements
    finally:
        _DIALECT.reset(tok)


@pytest.mark.parametrize("command", [
    "echo 'a >| docs/a.md'",
    'echo "x >| docs/a.md"',
    "ls >| out.txt",
    "git log 2>&1 | tee log.txt",
    "echo x > out.txt | cat",
])
def test_force_overwrite_redirect_does_not_change_other_commands(ws: Path, command: str) -> None:
    assert _cc(ws, command).decision == "allow"
    assert _agy(ws, f"bash -c \"{command}\"" if "'" in command else f"bash -c '{command}'").decision == "allow"


def test_clobber_redirect_is_no_longer_a_coverage_gap() -> None:
    from rge.cc.hook import _gaps

    assert "clobber redirect" not in _gaps("echo x >| out.txt", True)


def test_a_piped_shell_running_a_script_is_not_a_pipe_gap_for_sh_or_zsh_files() -> None:
    from rge.cc.hook import _gaps

    assert "pipe into a shell" not in _gaps("echo hi | sh tools/w.sh", True)
    assert "pipe into a shell" not in _gaps("echo hi | zsh tools/w.zsh", True)


@pytest.mark.parametrize("shell", ["sh", "bash", "zsh", "dash"])
def test_decoded_text_piped_into_any_of_the_shells_is_a_coverage_gap_too(shell: str) -> None:
    from rge.cc.hook import _gaps

    assert "decode to shell" in _gaps(f"echo aGk= | base64 -d | {shell}", True)


# --- direct expectations for the paths compared above (round 2, Astra) -----------------------------------------------

@pytest.mark.parametrize("shell", ["sh", "zsh", "dash"])
@pytest.mark.parametrize("template,expected", [
    ("uv run {sh} -c 'git push'", ("force_ask", "ESC-GIT-PUSH")),
    ("bash -c \"{sh} -c 'git push'\"", ("force_ask", "ESC-GIT-PUSH")),
    ("{sh} -c \"bash -c 'git push'\"", ("force_ask", "ESC-GIT-PUSH")),
    ("{sh} <<'EOF'\nrm docs/README.md\nEOF", ("deny", "DENY-DOCS-DEL")),
    ("echo 'git push' | {sh}", ("force_ask", "ESC-GIT-PUSH")),
    ("echo 'git push' | {sh} -s", ("force_ask", "ESC-GIT-PUSH")),
    ("{sh} -c 'echo $0 $1' name arg", ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
    ("{sh} -c 'git push' > .agents/out.txt", ("deny", "DENY-PROTECTED-WRITE")),
    ("{sh} -n tools/w.sh", ("allow", None)),
    ("cd docs; {sh} -c 'rm README.md'", ("deny", "DENY-DOCS-DEL")),
])
def test_antigravity_expected_results(ws: Path, template: str, expected: tuple[str, Any], shell: str) -> None:
    d = _agy(ws, template.format(sh=shell))
    assert (d.decision, d.rule_id) == expected, d


# --- round 2 (Hydrogen r1): zsh forms that hid a command ---------------------------------------------------------------

R = "r" + "m"


@pytest.mark.parametrize("command,expected", [
    ("zsh -c 'echo x >&! docs/a.md'", ("deny", "DENY-DOCS-WRITE")),
    ("zsh -c 'echo x >&| docs/a.md'", ("deny", "DENY-DOCS-WRITE")),
    (f"bash -c 'echo \\>| {R} docs/README.md'", ("deny", "DENY-DOCS-DEL")),  # escaped `>`, then a real pipe
    (f"zsh -c 'if [[ -d docs ]] {R} docs/README.md'", ("deny", "DENY-DOCS-DEL")),
    ("zsh -c 'if [[ -d docs ]] git push'", ("force_ask", "ESC-GIT-PUSH")),
    ("zsh -c 'if [ -d docs ] git push'", ("force_ask", "ESC-GIT-PUSH")),
    ("zsh -c 'while (( 1 )) { git push }'", ("force_ask", "ESC-GIT-PUSH")),
    (f"zsh -c 'for d (docs) {R} $d/README.md'", ("deny", "DENY-DOCS-DEL")),
    ("zsh -c 'for d (a b) git push'", ("force_ask", "ESC-GIT-PUSH")),
    (f"zsh -c '{R} $argv[1]' _ docs/README.md", ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
    ("zsh -c 'print \"git push\" | zsh'", ("force_ask", "ESC-GIT-PUSH")),
    ("zsh -c 'print -r -- \"git push\" | zsh'", ("force_ask", "ESC-GIT-PUSH")),
    ("zsh -c 'if [[ -d docs ]]; then echo hi; fi'", ("allow", None)),
    ("zsh -c '[[ -d docs ]] && echo hi'", ("allow", None)),
])
def test_zsh_forms_antigravity(ws: Path, command: str, expected: tuple[str, Any]) -> None:
    d = _agy(ws, command)
    assert (d.decision, d.rule_id) == expected, d


@pytest.mark.parametrize("command,expected", [
    ("echo x >&! .claude/hooks/a.md", ("deny", "DENY-PROTECTED-WRITE")),
    ("echo x >&| .claude/hooks/a.md", ("deny", "DENY-PROTECTED-WRITE")),
    (f"echo \\>| {R} .claude/settings.json", ("deny", "DENY-PROTECTED-DEL")),
    (f"if [[ -d .claude ]] {R} .claude/hooks/a.md", ("deny", "DENY-PROTECTED-DEL")),
    (f"zsh -c '{R} $argv[1]' _ .claude/settings.json", ("force_ask", "ESC-SCRIPT-UNINSPECTED")),
    ("print 'git push' | zsh", ("force_ask", "ESC-GIT-PUSH")),
])
def test_zsh_forms_claude_code(ws: Path, command: str, expected: tuple[str, Any]) -> None:
    c = _cc(ws, command)
    assert (c.decision, c.rule_id) == expected, c


def test_a_python_script_writing_a_zsh_script_is_a_script_write(ws: Path) -> None:
    for ext in ("sh", "zsh"):
        (ws / "tools" / f"gen_{ext}.py").write_text(
            "import sys\nopen('tools/out.%s', 'w').write('rm docs/README.md')\n" % ext, encoding="utf-8")
    sh, zsh = _agy(ws, "python tools/gen_sh.py"), _agy(ws, "python tools/gen_zsh.py")
    assert (sh.decision, sh.rule_id) == (zsh.decision, zsh.rule_id), (sh, zsh)
    assert zsh.decision == "force_ask", zsh


def test_a_redirect_into_a_file_named_bash_is_not_a_pipe_gap() -> None:
    from rge.cc.hook import _gaps

    assert "pipe into a shell" not in _gaps("echo hi >| bash", True)
    assert "pipe into a shell" not in _gaps("echo hi >&| bash", True)
    assert "pipe into a shell" in _gaps("echo hi | bash", True)


# --- round 3 (Astra r2, Hydrogen r2) -----------------------------------------------------------------------------------

def _split_redirects(text: str, dialect: str) -> tuple[list[str], list[str]]:
    from rge.agy.adapter import _DIALECT, _extract_redirects, _tokenize_statement

    tok = _DIALECT.set(dialect)
    try:
        return _extract_redirects(_tokenize_statement(text))
    finally:
        _DIALECT.reset(tok)


def test_spaced_bang_redirect_keeps_the_word_as_an_argument_too() -> None:
    targets, rest = _split_redirects(f"{R} >! docs/a.md", "bash")
    assert targets == ["!", "docs/a.md"]
    assert rest == [R, "docs/a.md"]  # bash: the word is the command's argument


def test_spaced_bang_redirect_after_a_delete_is_still_a_delete(ws: Path) -> None:
    from rge.agy.adapter import adapt
    from rge.agy.paths import PathConfig

    w = str(ws).replace("\\", "/")
    cfg = PathConfig(workspace_roots=(w,), home_dir=_home(ws), governance_dirs=(PKG,))
    cmd = f"bash -c '{R} >! docs/README.md'"
    queries = adapt({"workspacePaths": [w], "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": w}}},
                    cfg).queries
    assert ("delete_file", "DocsDir") in {(q.action, q.resource) for q in queries}  # bash: the word is deleted
    assert ("write_file", "DocsDir") in {(q.action, q.resource) for q in queries}  # zsh: the word is written
    assert _agy(ws, cmd).decision == "deny"
    rq = adapt({"workspacePaths": [w], "toolCall": {"name": "run_command", "args": {
        "CommandLine": f"bash -c '{R} -rf >! build'", "Cwd": w}}}, cfg).queries
    assert ("delete_file", "build") in {(q.action, q.resource) for q in rq}  # the operand, not only the flag
    c = _cc(ws, f"{R} -rf >! build")
    assert c.decision == "force_ask", c


def test_a_short_conditional_does_not_keep_later_assignments_conditional(ws: Path) -> None:
    # x=safe after the short `if` replaces the earlier value, as it does after a full `if ...; fi`
    for cond in ("if [[ -d a ]] echo ok", "if [[ -d a ]]; then echo ok; fi"):
        d = _agy(ws, f"bash -c 'x=docs; {cond}; x=safe; {R} $x/a.md'")
        assert d.decision == "allow", (cond, d)


@pytest.mark.parametrize("command,gap", [
    ("echo x >| bash", False),
    ("echo x >&| bash", False),
    ("echo x \\>| bash", True),  # escaped `>`: a real pipe into bash
    ("echo x \\\\>| bash", False),  # literal backslash, then a real `>|`
    ("echo x | bash", True),
])
def test_pipe_gap_label_agrees_with_the_statement_split(command: str, gap: bool) -> None:
    from rge.agy.adapter import _DIALECT, _split_statements
    from rge.cc.hook import _gaps

    assert ("pipe into a shell" in _gaps(command, True)) is gap
    tok = _DIALECT.set("bash")
    try:
        assert (len(_split_statements(command)) == 2) is gap
    finally:
        _DIALECT.reset(tok)


@pytest.mark.parametrize("command,expected", [
    # without -r, zsh's print turns \\n into a newline (two commands); with -r the text stays one harmless word
    (f"zsh -c \"print 'echo a\\n{R} docs/a.md' | zsh\"", ("deny", "DENY-DOCS-DEL")),
    (f"zsh -c \"print -r 'echo a\\n{R} docs/a.md' | zsh\"", ("allow", None)),
    ("zsh -c \"print 'echo hi' | zsh\"", ("allow", None)),
    ("zsh -c \"print 'see docs/a.md'\"", ("allow", None)),  # print alone only prints
    ("zsh -c \"print -l 'git push' | zsh\"", ("force_ask", "ESC-SCRIPT-UNINSPECTED")),  # -l: not followed
])
def test_zsh_print_escape_modes(ws: Path, command: str, expected: tuple[str, Any]) -> None:
    d = _agy(ws, command)
    assert (d.decision, d.rule_id) == expected, d


# --- round 4 (Astra r3, Hydrogen r3) -----------------------------------------------------------------------------------

@pytest.mark.parametrize("command,asks", [
    ("echo hello >! out.txt", True),  # bash: echo gets out.txt as an argument; zsh: it writes out.txt
    ("echo hello >>! out.txt", True),
    ("echo hello >&! out.txt", True),
    ("echo hello >!out.txt", False),  # attached: both shells give echo the same arguments
    ("echo hello >| out.txt", False),
    ("echo '>! out.txt'", False),  # quoted text
    ("echo \\>! out.txt", False),  # escaped `>`
])
def test_a_spaced_bang_redirect_asks(ws: Path, command: str, asks: bool) -> None:
    c = _cc(ws, command)
    d = _agy(ws, f"bash -c \"{command}\"" if "'" in command else f"bash -c '{command}'")
    expected = "force_ask" if asks else "allow"  # round 5 (Astra): the harmless forms are allowed, not just not asked
    assert c.decision == expected, c
    assert d.decision == expected, d
    if asks:
        assert "bash and zsh" in (d.reason or ""), d


@pytest.mark.parametrize("text,targets", [
    ("echo \\\\>!x", ["!x", "x"]),  # even: a literal backslash, then a real `>!x` (both readings)
    ("echo \\>!x", []),  # odd: a literal `>!x`
    ("echo a\\>b", []),  # an escaped `>` inside a word
    ("echo a\\\\>b", ["b"]),
    ("echo x\\>", []),
    ("echo x\\\\> f.md", ["f.md"]),  # round 6: even at the end of a word, then a spaced target
    ("echo x\\> f.md", []),
])
def test_escaped_greater_than_is_text_in_bash(text: str, targets: list[str]) -> None:
    assert _split_redirects(text, "bash")[0] == targets


def test_backslash_before_greater_than_is_a_path_character_in_powershell() -> None:
    # PowerShell: `docs\>out.txt` would be the folder name `docs\` then a redirect; only a `\>` at the end of a word
    # was ever treated as text there, and that stays
    assert _split_redirects("echo a\\>b", "ps")[0] == ["b"]
    assert _split_redirects("echo x\\>", "ps")[0] == []


def test_print_stops_reading_options_at_double_dash(ws: Path) -> None:
    from rge.agy.adapter import _echo_text, _tokenize_statement

    assert _echo_text("print", _tokenize_statement("print -- -r hello"), "bash") == "-r hello"
    assert _echo_text("print", _tokenize_statement("print -r -- -n hello"), "bash") == "-n hello"


def test_even_backslashes_before_a_spaced_redirect_still_write(ws: Path) -> None:
    c = _cc(ws, "echo x\\\\> .claude/hooks/a.md")  # bash: `x\\` then a real `>`
    assert (c.decision, c.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), c
    assert _cc(ws, "echo x\\> .claude/hooks/a.md").decision == "allow"  # odd: a literal `>`
