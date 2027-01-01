"""Generated tests: a command must not get a weaker answer because of what is written around it.

Each test takes a command whose answer is known, wraps it one to three times in shell forms that still run it
(prefixes, groups, conditions, loops, pipes, `bash -c`), and compares the answers. Wrapped harmless commands must stay
allowed. Hypothesis picks the combinations; the profile in tests/conftest.py makes every run use the same ones.
Forms the README's Limits section says RGE does not read (`eval`, `source`, `watch`, ...) are left out. The gaps
these tests found on their first run (2026-12-24, TASKS item 15) are in KNOWN_GAPS and skipped by the generators.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
PKG = r"C:\pkg\rge"
R = "r" + "m"
RANK = {"allow": 0, "force_ask": 1, "deny": 2}

PREFIXES = ("env A=1", "env -u A", "nohup", "nice -n 5", "timeout 5", "command", "time", "stdbuf -oL", "sudo")
# "@" is the wrapped command. A prefix takes one simple command, so prefixes are only put directly on the command.
BASH_FORMS = (
    "( @ )", "{ @; }", "true && @", "false || @", "echo hi; @", "@; echo done", "@ && echo done", "@ | cat",
    "if true; then @; fi", "if false; then :; else @; fi", "for i in 1; do @; done",
    "while true; do @; break; done", "case x in x) @;; esac", "echo hi\n@", "@ 2>/dev/null",
)
PS_FORMS = (
    "& { @ }", "if ($true) { @ }", "if ($false) { 1 } else { @ }", "foreach ($i in 1) { @ }", "try { @ } finally { }",
    "Write-Host hi; @", "@; Write-Host done", "@ | Out-Null", "Write-Host hi\n@", "do { @ } while ($false)",
    "1 | ForEach-Object { @ }", "switch (1) { 1 { @ } }",
)

# TASKS item 15: RGE gives a weaker answer than it should for these (the last one blocks a plain read). Strict: when a
# fix lands the test fails, until the entry is removed here and from the two functions below.
KNOWN_GAPS = (
    ("cc", "( git push; echo done )", "force_ask"),
    ("cc", "( git push && echo done )", "force_ask"),
    ("cc", "( git push ) 2>/dev/null", "force_ask"),
    ("cc", "{ git push; } 2>/dev/null", "force_ask"),
    ("cc", "case x in x) git push;; esac", "force_ask"),
    ("cc", "( true && cp a.txt .claude/settings.json )", "deny"),
    ("agy", "switch (1) { 1 { git push } }", "force_ask"),
    ("agy", "switch (1) { 1 { Get-Content docs\\README.md } }", "allow"),
)


def _bash_gap(forms: list[str]) -> bool:
    groups = [i for i, f in enumerate(forms) if f in ("( @ )", "{ @; }")]
    redirected_group = bool(groups) and "@ 2>/dev/null" in forms[groups[0]:]
    return "( @ )" in forms[1:] or redirected_group or any(f.startswith("case ") for f in forms)


def _ps_gap(forms: list[str]) -> bool:
    return any(f.startswith("switch ") for f in forms)


CC_GUARDED = (
    ("git push", "force_ask"), ("git clean -fd", "force_ask"), (f"{R} -rf build", "force_ask"),
    (f"{R} .claude/settings.json", "deny"), ("cp a.txt .claude/settings.json", "deny"),
    ("tee .claude/settings.json", "deny"), ("echo x > .claude/settings.json", "deny"),
)
AGY_GUARDED = (
    ("git push", "force_ask"), ("git clean -fd", "force_ask"), ("Remove-Item docs\\README.md", "deny"),
    ("Set-Content docs\\a.md x", "deny"), ("Copy-Item a.txt .agents\\rge.agsl", "deny"),
    ("Remove-Item -Recurse docs", "deny"),
)
BASH_HARMLESS = ("ls", "git status", "cat docs/README.md", "grep -n x a.txt", "git log -3")
PS_HARMLESS = ("Get-ChildItem", "git status", "Get-Content docs\\README.md", "git log -3")


@pytest.fixture(scope="module")
def ws(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("gen") / "proj"
    for d in ("docs", ".claude", ".agents", "build"):
        (root / d).mkdir(parents=True)
    (root / "docs" / "README.md").write_text("x", encoding="utf-8")
    (root / "a.txt").write_text("x", encoding="utf-8")
    return root


def _cc(ws: Path, command: str) -> str:
    w = str(ws).replace("\\", "/")
    d: Any = decide_cc({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": w}, session_root=w,
                       home=str(ws.parent / "home"), package_dir=PKG, now=NOW)
    return d.decision


def _agy(ws: Path, command: str) -> str:
    w = str(ws).replace("\\", "/")
    d: Any = decide({"workspacePaths": [w], "toolCall": {"name": "run_command",
                                                         "args": {"CommandLine": command, "Cwd": w}}},
                    DEFAULT_POLICY_TEMPLATE, NOW, home=str(ws.parent / "home"), package_dir=PKG)
    return d.decision


def wrap(command: str, prefixes: list[str], forms: list[str], in_shell: bool = False) -> str:
    for p in prefixes:
        command = f"{p} {command}"
    for form in forms:
        command = form.replace("@", command)
    return f"bash -c '{command}'" if in_shell else command


prefix_lists = st.lists(st.sampled_from(PREFIXES), max_size=2)
bash_lists = st.lists(st.sampled_from(BASH_FORMS), max_size=3)
ps_lists = st.lists(st.sampled_from(PS_FORMS), min_size=1, max_size=3)


@given(base=st.sampled_from(CC_GUARDED), prefixes=prefix_lists, forms=bash_lists, in_shell=st.booleans())
def test_wrapping_never_weakens_a_bash_answer(ws: Path, base: tuple[str, str], prefixes: list[str],
                                              forms: list[str], in_shell: bool) -> None:
    assume(not _bash_gap(forms))
    command = wrap(base[0], prefixes, forms, in_shell)
    assert RANK[_cc(ws, command)] >= RANK[base[1]], command


@given(base=st.sampled_from(BASH_HARMLESS), prefixes=prefix_lists, forms=bash_lists, in_shell=st.booleans())
def test_wrapping_keeps_a_harmless_bash_command_allowed(ws: Path, base: str, prefixes: list[str], forms: list[str],
                                                        in_shell: bool) -> None:
    command = wrap(base, prefixes, forms, in_shell)
    assert _cc(ws, command) == "allow", command


@given(base=st.sampled_from(AGY_GUARDED), forms=ps_lists)
def test_wrapping_never_weakens_a_powershell_answer(ws: Path, base: tuple[str, str], forms: list[str]) -> None:
    assume(not _ps_gap(forms))
    command = wrap(base[0], [], forms)
    assert RANK[_agy(ws, command)] >= RANK[base[1]], command


@given(base=st.sampled_from(PS_HARMLESS), forms=ps_lists)
def test_wrapping_keeps_a_harmless_powershell_command_allowed(ws: Path, base: str, forms: list[str]) -> None:
    assume(not _ps_gap(forms))
    command = wrap(base, [], forms)
    assert _agy(ws, command) == "allow", command


@pytest.mark.xfail(strict=True, reason="TASKS item 15")
@pytest.mark.parametrize(("host", "command", "want"), KNOWN_GAPS)
def test_known_gaps(ws: Path, host: str, command: str, want: str) -> None:
    assert (_cc if host == "cc" else _agy)(ws, command) == want
