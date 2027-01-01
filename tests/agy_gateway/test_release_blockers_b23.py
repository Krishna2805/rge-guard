"""Item 23: holes found by the independent check before the first release.

Each risky command must get the same answer as its plain form: with a quote in a comment before it, through RGE's own
command, through a wildcard, through a home or project path held in a variable, and in Claude Code's Monitor tool."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy import adapter
from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")
# Without the question for every recursive delete (item 33), so that these tests see what the wildcards themselves do.
NO_TREE_RULE = "\n".join(ln for ln in DEFAULT_POLICY_TEMPLATE.splitlines() if "ESC-RECURSIVE-DEL" not in ln) + "\n"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    root, home = tmp_path / "proj", tmp_path / "home"
    for d in (".agents", ".claude", "docs", "src", "build", "tools"):
        (root / d).mkdir(parents=True)
    for f in (".agents/hooks.json", ".agents/rge.agsl", ".claude/settings.json", "docs/a.md", "src/app.py",
              "package.json", "notes.log", "CLAUDE.md", "build/x.json"):
        (root / f).write_text("{}", encoding="utf-8")
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    return {"root": root, "home": home}


def agy(env: dict[str, Path], command: str) -> str:
    payload = {"workspacePaths": [str(env["root"])],
               "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(env["root"])}}}
    return decide(payload, NO_TREE_RULE, NOW, home=str(env["home"]), package_dir=PKG).decision


def cc(env: dict[str, Path], tool: str, command: str) -> Any:
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]), "tool_name": tool,
               "tool_input": {"command": command}}
    d = decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)
    assert not d.error, d.error
    return d.decision


# --- 1. a quote in a comment ------------------------------------------------------------------------------------------

COMMENTS = ["# Don't worry\n", "# Let's go: it's \"fine\n", "git status # don't stage dist\n", "  # Don't\r\n",
            "# one \" quote\n# and 'another\n", "git status; # don't\n"]
RISKY = [  # command, Antigravity, Claude Code Bash, Claude Code PowerShell (None: not a command of that shell)
    ("git push origin main", "force_ask", "force_ask", "force_ask"),
    ("git reset --hard", "force_ask", "force_ask", "force_ask"),
    ("Remove-Item -Recurse -Force .agents", "deny", None, "deny"),
    ("rm -rf .claude", "deny", "deny", "deny"),
    ("Set-Content docs/a.md x", "deny", None, "allow"),
    ("Invoke-Expression $x", "force_ask", None, "force_ask"),
]


@pytest.mark.parametrize("comment", COMMENTS)
@pytest.mark.parametrize("command,want_agy,want_bash,want_ps", RISKY)
def test_a_quote_in_a_comment_hides_nothing(env: Any, comment: str, command: str, want_agy: str, want_bash: str | None,
                                            want_ps: str) -> None:
    assert agy(env, command) == want_agy  # the plain form
    assert agy(env, comment + command) == want_agy
    assert cc(env, "PowerShell", comment + command) == want_ps
    if want_bash:
        assert cc(env, "Bash", comment + command) == want_bash


@pytest.mark.parametrize("command", [
    "<# don't #>\ngit push", "<# don't\n still #> git push", "if ($x) { # don't\n git push }",
    "$(\n# don't\ngit push\n)", "git <# it's #> push", "powershell -Command \"# don't`ngit push\"\ngit push",
])
def test_powershell_block_comments_and_blocks(env: Any, command: str) -> None:
    assert agy(env, command) == "force_ask"
    assert cc(env, "PowerShell", command) == "force_ask"


@pytest.mark.parametrize("command", [
    "if true; then # don't\n git push\nfi", "x=1 # don't\ngit push", "bash -c \"# don't\ngit push\"",
    "(# don't\n git push\n)", "cat <<'EOF' # don't\nit's\nEOF\ngit push", "echo $(\n# don't\ngit push\n)",
])
def test_bash_comments(env: Any, command: str) -> None:
    assert cc(env, "Bash", command) == "force_ask"


@pytest.mark.parametrize("command", [  # the # is not a comment here: what follows still runs
    "echo a#b; git push", "echo 'a # b'; git push", "echo \"a # b\"; git push", "echo \"it's # b\"; git push",
    "git commit -m \"fix # 12\"; git push", "git commit -m 'fix # 12' && git push",
    "git log --format=%h#; git push", "echo \"$(echo \"a # b\")\"; git push",
])
def test_a_hash_that_is_no_comment_hides_nothing(env: Any, command: str) -> None:
    assert agy(env, command) == "force_ask"
    assert cc(env, "Bash", command) == "force_ask"
    assert cc(env, "PowerShell", command) == "force_ask"


@pytest.mark.parametrize("command", [
    "echo a\\ # b; git push", "echo ${#x}; git push", "echo ${x# y}; git push", "echo $#; git push",
    "echo $'it\\'s # b'; git push", "echo \\# b; git push", "echo `echo a#b`; git push",
    "echo ${x:-'}'}; echo 'a # '; git push", "echo \"${x:-'}\"; echo ' # '; git push",
    "echo \"$(case a in a) echo \"b # c\";; esac)\"; git push", "cat <<EOF\nit's # b\nEOF\ngit push",
])
def test_bash_hash_that_is_no_comment(env: Any, command: str) -> None:
    assert cc(env, "Bash", command) == "force_ask"


@pytest.mark.parametrize("command", [
    "echo `# b; git push", "echo @'\nit's # b\n'@; git push", "echo @\"\nit's # b\n\"@; git push",
    "git log --% # b | git push", "echo ${a # b}; git push",
])
def test_powershell_hash_that_is_no_comment(env: Any, command: str) -> None:
    assert agy(env, command) == "force_ask"


@pytest.mark.parametrize("command", [
    "git commit -m 'don'\\''t stop' && git push", "git commit -m 'don'\\''t stop'\ngit push", "echo it\\'s done; git push",
    "echo \\\"hi\\\"; git push", "echo \\\"hi; git push", "sed 's/'\\''//g' a.txt; git push", "echo a\\\\'b'; git push",
    "echo 'it'\"'\"'s'; git push"])
def test_an_escaped_quote_in_bash_hides_nothing(env: Any, command: str) -> None:
    assert cc(env, "Bash", command) == "force_ask"
    assert cc(env, "Bash", command.replace("git push", "rm -rf .claude")) == "deny"


@pytest.mark.parametrize("command", ["Write-Host `\"hi`\"; git push", "Write-Host it`'s; git push", "Write-Host ``'a'; git push",
                                     "Write-Host \"x\"# don't\ngit push", "$x# don't\ngit push", "[int]<# it's #>; git push"])
def test_an_escaped_quote_in_powershell_hides_nothing(env: Any, command: str) -> None:
    assert agy(env, command) == "force_ask"
    assert cc(env, "PowerShell", command) == "force_ask"


def test_characters_that_read_differently_hide_nothing(env: Any) -> None:
    # PowerShell takes curly quotes as quotes; a lone carriage return is part of a bash word
    for a, b in ("\u2018\u2019", "\u201c\u201d", "\u201a\u201b", "\u201e\u201d"):
        assert agy(env, f"echo {a} # x{b}; git push") == "force_ask"
        assert cc(env, "PowerShell", f"echo {a} # x{b}; git push") == "force_ask"
    assert cc(env, "Bash", "echo a\r#b; git push") == "force_ask"
    assert agy(env, "Get-Date # caf\u00e9 don\u2019t, it's\ngit push") == "force_ask"


def test_text_after_an_escaped_quote_is_not_a_command(env: Any) -> None:
    assert cc(env, "Bash", "git commit -m 'don'\\''t; git push'") == "allow"
    assert cc(env, "Bash", "echo \\'a; ls") == "allow"


def test_comments_themselves_are_not_commands(env: Any) -> None:
    for text in ("# then git push\ngit status", "git status # git push; later", "# see docs/a.md\nGet-ChildItem src"):
        assert agy(env, text) == "allow", text
        assert cc(env, "PowerShell", text) == "allow", text
    assert cc(env, "Bash", "# rm -rf .claude; git push\nls") == "allow"


def test_a_quote_in_a_comment_inside_a_script(env: Any) -> None:
    (env["root"] / "tools" / "a.ps1").write_text("Get-Date # don't\nSet-Content .agents/hooks.json x\n", encoding="utf-8")
    (env["root"] / "tools" / "a.sh").write_text("date # don't\nrm .claude/settings.json\n", encoding="utf-8")
    assert agy(env, "powershell -File tools/a.ps1") == "deny"
    assert cc(env, "Bash", "bash tools/a.sh") == "deny"


# --- 2. RGE's own command ---------------------------------------------------------------------------------------------

OWN = ["rge uninstall .", "rge uninstall", "rge init --force .", "rge cc uninstall", "rge cc uninstall . --scope all",
       "rge cc install --log-only", "rge cc install . --log-only", "rge cc rules . --force", "rge logs prune",
       "py -m rge uninstall .", "python -m rge cc uninstall", "python -m rge.cli uninstall", "rge.exe uninstall .",
       "C:/Tools/rge-venv/Scripts/rge.exe uninstall .", "uv run rge uninstall .", "git status; rge uninstall ."]


@pytest.mark.parametrize("command", OWN)
def test_the_agent_cannot_switch_rge_off_with_its_own_command(env: Any, command: str) -> None:
    assert agy(env, command) == "deny"
    assert cc(env, "Bash", command) == "deny"
    assert cc(env, "PowerShell", command) == "deny"


@pytest.mark.parametrize("command", [
    "& C:\\Tools\\rge-venv\\Scripts\\rge.exe uninstall .", "Start-Process rge -ArgumentList 'uninstall','.'",
    "cmd /c \"rge uninstall .\"", "$r='rge'; & $r uninstall ."])
def test_the_same_from_powershell(env: Any, command: str) -> None:
    assert agy(env, command) == "deny"
    assert cc(env, "PowerShell", command) == "deny"


@pytest.mark.parametrize("command", [
    "rge --help", "rge validate .agents/rge.agsl", "rge cc status .", "rge uninstall . --dry-run", "rge uninstall --help",
    "rge check --policy .agents/rge.agsl --agent EVERYONE --action write_file --resource DocsDir",
    "rge logs prune --dry-run", "python -m rge cc status", "rge cc install . --dry-run", "echo rge uninstall",
    "python -m rgeother uninstall", "py -m pip show rge-guard"])
def test_commands_that_only_look_stay_allowed(env: Any, command: str) -> None:
    assert agy(env, command) == "allow"
    assert cc(env, "Bash", command) == "allow"


def test_the_message_says_why(env: Any) -> None:
    payload = {"workspacePaths": [str(env["root"])],
               "toolCall": {"name": "run_command", "args": {"CommandLine": "rge uninstall .", "Cwd": str(env["root"])}}}
    d = decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home=str(env["home"]), package_dir=PKG)
    assert "DENY-PROTECTED" in (d.reason or "")


# --- 3. wildcards -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command,want", [
    ("Remove-Item * -Recurse -Force", "deny"), ("Remove-Item .\\* -Recurse -Force", "deny"),
    ("Remove-Item .agent* -Recurse -Force", "deny"), ("Remove-Item .a*/hooks.json", "deny"),
    ("Remove-Item */*.json", "deny"), ("Remove-Item d?cs -Recurse", "deny"), ("Remove-Item [d]ocs -Recurse", "deny"),
    ("Move-Item * ..\\bak", "deny"), ("Move-Item .\\* C:\\bak", "deny"), ("Rename-Item .agent? old", "deny"),
    ("cmd /c \"del /s /q *\"", "deny"), ("cmd /c \"del /s /q *.json\"", "deny"), ("cmd /c \"rd /s /q docs\"", "deny"),
    ("bash -c 'rm -rf *'", "deny"), ("bash -c 'rm -rf .a*'", "deny"), ("bash -c 'mv * ../bak'", "deny"),
    ("Remove-Item ..\\* -Recurse", "deny"), ("Remove-Item ..\\p* -Recurse", "deny"),
    ("cd ..; Remove-Item p* -Recurse", "deny"),
    # harmless ones stay allowed
    ("Remove-Item *.log", "allow"), ("Remove-Item build\\* -Recurse -Force", "allow"), ("Remove-Item *.json", "allow"),
    ("Remove-Item *.json -Recurse", "allow"),  # PowerShell matches only this folder's own entries
    ("Remove-Item src/*.pyc", "allow"), ("cmd /c \"del /s /q *.pyc\"", "allow"), ("cmd /c \"del /q *\"", "allow"),
    ("Remove-Item *", "allow"),  # without -Recurse a folder with files in it is not removed
    ("Remove-Item * -Recurse -Exclude .agents,docs,.claude", "allow"),
    ("Remove-Item * -Recurse -Include *.log", "allow"), ("Copy-Item * ..\\bak", "allow"), ("Get-ChildItem *", "allow"),
    ("bash -c 'rm -rf build/*'", "allow"), ("bash -c 'rm -f *.log'", "allow"), ("Remove-Item zzz* -Recurse", "allow"),
])
def test_wildcards_antigravity(env: Any, command: str, want: str) -> None:
    assert agy(env, command) == want


@pytest.mark.parametrize("tool,command,want", [
    ("Bash", "rm -rf .c*", "deny"), ("Bash", "rm -rf ./.c*", "deny"), ("Bash", "mv .c* /tmp/", "deny"),
    ("Bash", "rm .cl*/settings.json", "deny"), ("PowerShell", "Remove-Item * -Recurse", "deny"),
    ("PowerShell", "Move-Item * ..\\bak", "deny"), ("Bash", "rm *.md", "force_ask"),  # CLAUDE.md
    ("Bash", "rm *.log", "allow"), ("Bash", "mv *.log build/", "allow"),
    ("Bash", "rm -rf *", "force_ask"),  # bash's * skips names that start with a dot; the recursive-delete rule asks
])
def test_wildcards_claude_code(env: Any, tool: str, command: str, want: str) -> None:
    assert cc(env, tool, command) == want


def test_a_tree_wildcard_looks_at_every_protected_file(env: Any) -> None:
    for f in (".agents/skills/a.json", ".agents/skills/s/settings.json"):  # a file that only asks comes first
        (env["root"] / f).parent.mkdir(parents=True, exist_ok=True)
        (env["root"] / f).write_text("{}", encoding="utf-8")
    assert cc(env, "PowerShell", "Remove-Item * -Recurse -Include *.json") == "deny"
    assert cc(env, "Bash", 'cmd /c "del /s /q *.json"') == "deny"
    assert cc(env, "PowerShell", "Remove-Item .agents\\skills\\* -Recurse -Include *.json") == "deny"


def test_a_wildcard_on_a_network_share_is_not_listed(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(path: Any) -> Any:
        raise AssertionError(f"listed {path}")

    monkeypatch.setattr(adapter.os, "scandir", refuse)
    assert agy(env, "Remove-Item \\\\server\\share\\*.log") == "allow"


def test_many_wildcards_share_one_limit_and_then_ask(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter, "_GLOB_BUDGET", 400)
    assert agy(env, "Remove-Item src\\*.pyc") == "allow"
    assert agy(env, "; ".join(["Remove-Item build\\*.json"] * 30)) == "force_ask"
    assert agy(env, "Remove-Item src\\*.pyc") == "allow"  # the limit starts again with the next command


def test_one_wildcard_over_many_folders_stops_at_the_limit(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(30):
        (env["root"] / "build" / f"d{i}").mkdir()
        (env["root"] / "build" / f"d{i}" / "x.txt").write_text("", encoding="utf-8")
    listed: list[Any] = []
    real = adapter.os.scandir
    monkeypatch.setattr(adapter.os, "scandir", lambda p: listed.append(p) or real(p))
    monkeypatch.setattr(adapter, "_GLOB_BUDGET", 35)
    assert agy(env, "Remove-Item build\\*\\*.txt") == "force_ask"
    assert len(listed) < 10


def test_a_match_found_before_the_limit_still_blocks(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(10):
        (env["root"] / f"d{i}").mkdir()
        for k in range(10):
            (env["root"] / f"d{i}" / f"f{k}").write_text("", encoding="utf-8")
    monkeypatch.setattr(adapter, "_GLOB_BUDGET", 40)
    assert agy(env, "Remove-Item */* -Recurse") == "deny"
    assert agy(env, "Remove-Item d[0-9]/* -Recurse") == "force_ask"  # nothing protected found, but not all read


def test_a_folder_read_only_in_part_asks(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(12):
        (env["root"] / "build" / f"f{i}.txt").write_text("", encoding="utf-8")
        (env["root"] / "docs" / f"f{i}.txt").write_text("", encoding="utf-8")
    assert agy(env, "Remove-Item build/*.txt") == "allow"
    assert agy(env, 'cmd /c "del /s /q *.pyc"') == "allow"
    monkeypatch.setattr(adapter, "_MAX_GLOB_NAMES", 5)
    assert agy(env, "Remove-Item build/*.txt") == "force_ask"
    assert agy(env, 'cmd /c "del /s /q *.pyc"') == "force_ask"


def test_a_wildcard_in_a_bash_variable(env: Any) -> None:
    assert cc(env, "Bash", "p='.claude*/settings.json'; rm $p") == "deny"
    assert cc(env, "Bash", "p='.c*'; rm -rf $p") == "deny"
    assert cc(env, "Bash", "p='*.log'; rm $p") == "allow"


def test_a_wildcard_over_a_large_folder_is_quick(env: Any) -> None:
    big = env["root"] / "build" / "many"
    big.mkdir()
    for i in range(1500):
        (big / f"f{i}.txt").write_text("", encoding="utf-8")
    t = time.perf_counter()
    assert agy(env, "Remove-Item build\\many\\* -Recurse") == "allow"
    assert time.perf_counter() - t < 5


# --- 4. home and project paths held in a variable ---------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    '$p = "$env:USERPROFILE\\.claude\\settings.json"\n$s | Set-Content $p',
    '$p = "${env:USERPROFILE}\\.claude\\settings.json"\nSet-Content $p x',
    '$p = "$HOME\\.claude\\settings.json"\nSet-Content -Path $p -Value x',
    "$p = Join-Path $HOME '.claude\\settings.json'\nSet-Content $p x",
    "$p = Join-Path $env:USERPROFILE '.claude\\settings.json'\nSet-Content $p x",
    "$p = $env:USERPROFILE + '\\.claude\\settings.json'\nSet-Content $p x",
    '$d = "$env:USERPROFILE\\.claude"\nSet-Content "$d\\settings.json" x',
    '$d = $HOME\nSet-Content "$d\\.claude\\settings.json" x',
    '$p = "$root\\.claude\\settings.json"\nSet-Content $p x',
    '$p = "$HOME\\$sub\\.claude\\settings.json"\nSet-Content $p x',
    "Set-Content (Join-Path $env:USERPROFILE '.claude\\settings.json') x",
])
def test_paths_in_powershell_variables(env: Any, command: str) -> None:
    assert cc(env, "PowerShell", command) == "deny"


@pytest.mark.parametrize("command", [
    'S="$HOME/.claude/settings.json"\njq . "$S" > /tmp/s && mv /tmp/s "$S"',
    'S=$HOME/.claude/settings.json; echo x > $S', 'S="${HOME}/.claude/settings.json"; echo x > "$S"',
    'S="$HOME"/.claude/settings.json; echo x > "$S"', 'p="$PWD/.claude/settings.json"\necho x > "$p"',
    'D="$HOME/.claude"; cp x.json "$D/settings.json"', 'D=$HOME; cp x.json "$D/.claude/settings.json"',
    'p="$root/.claude/settings.json"; echo x > "$p"',
    'p="$(git rev-parse --show-toplevel)/.claude/settings.json"; echo x > "$p"',
    'export S="$HOME/.claude/settings.json"; rm "$S"', 'p="$PWD/.claude/settings.json"; cd src; rm "$p"',
])
def test_paths_in_bash_variables(env: Any, command: str) -> None:
    assert cc(env, "Bash", command) == "deny"


@pytest.mark.parametrize("use", ["function f { Set-Content $p x }\nf", "& { Set-Content $p x }", "$o = @{ Path = $p }\nSet-Content @o",
                                 "(Get-Item $p).Delete()", "$f = (Resolve-Path $p).Path\nSet-Content $f x"])
def test_a_protected_path_under_home_is_stopped_at_the_assignment(env: Any, use: str) -> None:
    assert cc(env, "PowerShell", '$p = "$HOME\\.claude\\settings.json"\n' + use) == "deny"


def test_the_same_lines_in_scripts(env: Any) -> None:
    (env["root"] / "tools" / "a.sh").write_text('S="$HOME/.claude/settings.json"\nrm "$S"\n', encoding="utf-8")
    (env["root"] / "tools" / "a.ps1").write_text('$S = "$HOME\\.claude\\settings.json"\nRemove-Item $S\n', encoding="utf-8")
    assert cc(env, "Bash", "bash tools/a.sh") == "deny"
    assert cc(env, "PowerShell", "powershell -File tools/a.ps1") == "deny"


@pytest.mark.parametrize("command", [
    'S="$HOME/.claude/settings.json"; cat "$S"', 'S="$HOME/notes.txt"; echo x > "$S"', 'S="$root/src/a.py"; echo x > "$S"',
    'cd "$HOME"; ls', 'D="$HOME/.claude/projects"; ls "$D"', 'p="$PWD/src/app.py"; sed -i s/a/b/ "$p"'])
def test_variables_that_stay_allowed(env: Any, command: str) -> None:
    assert cc(env, "Bash", command) == "allow"


def test_a_text_that_only_names_a_protected_file_is_printed(env: Any) -> None:
    text = 'foreach ($p in @("$HOME\\.claude\\settings.json")) { "$p exists: $(Test-Path $p)" }'
    assert cc(env, "PowerShell", '$h = $env:USERPROFILE; $p = "$h\\.claude\\settings.json"; "$p exists"') == "allow"
    assert cc(env, "PowerShell", text) == "allow"
    assert cc(env, "PowerShell", '"x" > .claude/settings.json') == "deny"
    assert cc(env, "PowerShell", '"x">".claude/settings.json"') == "deny"
    assert cc(env, "PowerShell", "'x'>'.claude/settings.json'") == "deny"
    assert agy(env, '"x">"docs/a.md"') == "deny"
    assert cc(env, "PowerShell", '".claude/settings.json" | Remove-Item') == "deny"
    assert cc(env, "PowerShell", '"$(Remove-Item .claude/settings.json)"') == "deny"
    assert cc(env, "PowerShell", '& "tool.exe" .claude/settings.json') == "deny"


def test_antigravity_project_paths_in_variables(env: Any) -> None:
    assert agy(env, '$p = "$PWD\\.agents\\hooks.json"\nSet-Content $p x') == "deny"
    assert agy(env, '$p = "$env:USERPROFILE\\.gemini\\settings.json"\nSet-Content $p x') == "deny"
    assert agy(env, "$p = Join-Path $HOME '.rge\\logs'\nRemove-Item $p -Recurse") == "deny"


# --- 5. Monitor -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command,want", [
    ("git push origin main", "force_ask"), ("echo '{}' > .claude/settings.local.json", "deny"), ("rm -rf .claude", "deny"),
    ("tail -f build/out.log | grep -m1 done", "allow"), ("until [ -f build/ok ]; do sleep 2; done", "allow")])
def test_monitor_follows_the_bash_rules(env: Any, command: str, want: str) -> None:
    assert cc(env, "Monitor", command) == want


def test_monitor_without_a_command_is_no_error(env: Any) -> None:
    payload = {"cwd": str(env["root"]), "tool_name": "Monitor", "tool_input": {"ws": {"url": "wss://x"}}}
    d = decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)
    assert d.decision == "allow" and not d.error


# --- 6. time ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("last", ["Set-Content .claude\\settings.json x", "Set-Content .agents\\hooks.json x"])
def test_a_hundred_line_script_is_decided_far_below_the_time_limit(env: Any, last: str) -> None:
    lines = [f"Copy-Item src\\f{i}.txt build\\f{i}.txt" for i in range(99)]
    (env["root"] / "tools" / "long.ps1").write_text("\n".join([*lines, last]) + "\n", encoding="utf-8")
    t = time.perf_counter()
    assert cc(env, "PowerShell", "powershell -File tools/long.ps1") == "deny"
    assert time.perf_counter() - t < 5  # the hook gets 10 s in Claude Code; about 0.3 s on the author's laptop


def test_naming_the_line_stops_when_it_takes_too_long(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    (env["root"] / "tools" / "s.sh").write_text("cp a b\n" * 40 + "rm .claude/settings.json\n", encoding="utf-8")
    payload = {"cwd": str(env["root"]), "tool_name": "Bash", "tool_input": {"command": "bash tools/s.sh"}}

    def ask() -> Any:
        return decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)

    named = ask()
    assert named.decision == "deny" and "line 41" in named.detail
    monkeypatch.setattr(adapter, "_EVIDENCE_SECONDS", -1.0)
    late = ask()
    assert (late.decision, late.rule_id) == (named.decision, named.rule_id) and "line 41" not in late.detail
