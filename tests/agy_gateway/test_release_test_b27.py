"""Item 27: what the release test found. Classifier part: quotes in a commit message, Git Bash paths in the file
tools, everyday commands that were stopped for no reason, and what the messages say."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import HookDecision, decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import CCDecision, _enforce_answer, _target_summary, decide_cc

REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")
NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    root, home = tmp_path / "proj", tmp_path / "home"
    for d in (".agents", ".claude/rules", "docs", "src/__pycache__", "tools", "templates", "bad"):
        (root / d).mkdir(parents=True)
    for f in (".agents/hooks.json", ".agents/rge.agsl", ".claude/settings.json", "docs/a.md", "src/app.py", "src/app.pyc",
              "src/__pycache__/app.pyc", "CLAUDE.md", "README.md", "templates/a.txt", "bad/CLAUDE.md", "x.log"):
        (root / f).write_text("{}", encoding="utf-8")
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    return {"root": root, "home": home}


def agy(env: dict[str, Path], command: str, tool: str = "run_command", **args: Any) -> HookDecision:
    args = args or {"CommandLine": command, "Cwd": str(env["root"])}
    return decide({"workspacePaths": [str(env["root"])], "toolCall": {"name": tool, "args": args}},
                  DEFAULT_POLICY_TEMPLATE, NOW, home=str(env["home"]), package_dir=PKG)


def cc(env: dict[str, Path], command: str = "", tool: str = "Bash", **ti: Any) -> CCDecision:
    d = decide_cc({"cwd": str(env["root"]), "tool_name": tool, "tool_input": ti or {"command": command}},
                  session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)
    assert not d.error, d.error
    return d


def message(body: str, after: str = "", pre: str = "git commit -m ", delim: str = "'EOF'") -> str:
    return f"{pre}\"$(cat <<{delim}\n{body}\nEOF\n)\"{after}"


# --- 1. a heredoc message hides nothing after it (T9-1) ----------------------------------------------------------------

BODIES = ["fix: don't strip the \" from input", "add 5'10\" height parsing", "fix: it's \"quoted", "fix: users' \"name",
          "fix: don't\n\nThe parser dropped a \" before.", "fix: paren ) and it's \"odd", "it's `odd \" $(", "a ) b ( c"]
AFTER = [(" && git push", "force_ask"), ("\ngit push", "force_ask"), (" && git reset --hard origin/main", "force_ask"),
         (" && rm -rf .claude", "deny"), (" && echo '{}' > .claude/settings.json", "deny"),
         ("; echo x >> CLAUDE.md", "force_ask"), (" && rm -rf src", "force_ask")]


@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("after,want", AFTER)
@pytest.mark.parametrize("pre,delim", [("git commit -m ", "'EOF'"), ("git add -A && git commit -am ", '"EOF"'),
                                       ("gh pr create --title t --body ", "'EOF'"), ("x=", "'EOF'")])
def test_a_quote_in_a_message_hides_nothing(env: Any, body: str, after: str, want: str, pre: str, delim: str) -> None:
    assert cc(env, message(body, after, pre, delim)).decision == want


def test_a_quote_in_an_unquoted_heredoc_message(env: Any) -> None:
    assert cc(env, message("fix: it's \"odd", " && git push", delim="EOF")).decision == "force_ask"


def test_a_second_heredoc_after_the_message_is_read(env: Any) -> None:
    second = "\npython - <<'PY'\nopen('.claude/settings.json','w').write('{}')\nPY\n"
    assert cc(env, message("fix: it's \"odd", second)).decision == "deny"


# --- 2. a message that only names something is text (T9-2) --------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "docs: tidy\n\nUpdate CLAUDE.md", "chore: ignore .claude/settings.local.json", "docs\n\ngit push is manual",
    "x\n\nrm -rf node_modules before install", "Mention `git push` in README.", "- [ ] check .claude/settings.json",
    "x\n\necho hi > .claude/settings.json"])
@pytest.mark.parametrize("pre", ["git commit -m ", "git add -A && git commit -m ", "git -C . commit -am ",
                                 "gh pr create --title t --body ", "gh issue comment 1 --body "])
def test_message_text_is_not_a_command(env: Any, body: str, pre: str) -> None:
    assert cc(env, message(body, " && git status", pre)).decision == "allow"


@pytest.mark.parametrize("command", [
    message("git push", pre="bash -c "), message("git push", pre="eval "), message("git push", pre="sh -c "),
    message("git push", pre="x=", after="; bash -c \"$x\""),
    "x=1; \"$(cat <<'EOF'\ngit push\nEOF\n)\"",
    message("$(git push)", delim="EOF"), message("`git push`", delim="EOF"),
    "git commit -m \"$(bash <<'EOF'\ngit push\nEOF\n)\"", "git commit -m \"$(cat <<'EOF' | sh\ngit push\nEOF\n)\"",
    "git -c alias.x='!sh -c' x \"$(cat <<'EOF'\ngit push\nEOF\n)\"",
    "git commit -m \"$(python - <<'EOF'\nimport os; os.system('git push')\nEOF\n)\"",
    "git(){ sh -c \"$3\"; }; " + message("git push")])
def test_text_that_is_run_still_asks(env: Any, command: str) -> None:
    assert cc(env, command).decision in ("force_ask", "deny"), command


def test_a_script_inside_the_substitution_is_read(env: Any) -> None:
    code = "x=\"$(python - <<'EOF'\nopen('.claude/settings.json','w').write('it\\'s \"')\nEOF\n)\""
    assert cc(env, code).decision == "deny"


def test_the_message_body_is_not_logged() -> None:
    t = _target_summary({"tool_name": "Bash", "tool_input": {"command": message("very private", " && git push")}})
    assert "very private" not in t["command"] and "git push" in t["command"]


# --- 3. Git Bash paths in Claude Code's file tools (C-1) -----------------------------------------------------------------

def posix(p: Path, upper: bool = False) -> str:
    s = str(p).replace("\\", "/")
    return "/" + (s[0].upper() if upper else s[0].lower()) + s[2:]


@pytest.mark.parametrize("upper", [False, True])
@pytest.mark.parametrize("tool,key,extra", [("Write", "file_path", {"content": "{}"}), ("Edit", "file_path", {"old_string": "a"}),
                                            ("MultiEdit", "file_path", {}), ("NotebookEdit", "notebook_path", {})])
def test_git_bash_paths_in_file_tools(env: Any, tool: str, key: str, extra: dict[str, str], upper: bool) -> None:
    root, home = posix(env["root"], upper), posix(env["home"], upper)
    assert cc(env, tool=tool, **{key: root + "/.claude/settings.json"}, **extra).decision == "deny"
    assert cc(env, tool=tool, **{key: home + "/.claude/settings.json"}, **extra).decision == "deny"
    assert cc(env, tool=tool, **{key: root + "/CLAUDE.md"}, **extra).decision == "force_ask"
    assert cc(env, tool=tool, **{key: root + "/src/app.py"}, **extra).decision == "allow"


def test_git_bash_path_matches_an_own_rule(env: Any) -> None:
    policy = "RULE R1 : EVERYONE cannot write_file ON src/app.py -> deny ;\nRULE R2 : EVERYONE cannot read_file ON src/app.pyc -> deny ;"
    for tool, name in (("Write", "app.py"), ("Read", "app.pyc")):
        d = decide_cc({"cwd": str(env["root"]), "tool_name": tool, "tool_input": {"file_path": posix(env["root"]) + "/src/" + name}},
                      session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW, policy_text=policy)
        assert d.decision == "deny"


# --- 4. everyday commands that were stopped (T9-3, T9-4, T5-1) ------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "Get-ChildItem -Recurse -Filter *.pyc | Remove-Item", "Get-ChildItem -Recurse -Include *.pyc -File | Remove-Item -Force",
    "Get-ChildItem -Path . -Recurse -Filter *.log | Remove-Item", "Get-ChildItem -Recurse -Filter *.pyc | Remove-Item -WhatIf",
    "Get-ChildItem -Recurse -Filter *.log | ForEach-Object { Remove-Item $_.FullName }",
    "Get-ChildItem -Recurse -Filter *.py | ForEach-Object { (Get-Content $_.FullName) -replace 'a','b' | Set-Content $_.FullName }"])
def test_a_filtered_listing_is_compared_with_the_files(env: Any, command: str) -> None:
    assert agy(env, command).decision == "allow"
    assert cc(env, command, "PowerShell").decision == "allow"


@pytest.mark.parametrize("command", [
    "Get-ChildItem -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force",
    "Get-ChildItem -Recurse -Include node_modules,__pycache__ -Directory | Remove-Item -Recurse -Force"])
def test_a_filtered_folder_listing(env: Any, command: str) -> None:
    assert agy(env, command).decision == "force_ask"  # item 33: a recursive delete asks here too
    assert cc(env, command, "PowerShell").decision == "force_ask"  # a recursive delete


@pytest.mark.parametrize("command,want_agy,want_cc", [
    ("Get-ChildItem -Recurse -Filter *.md | Remove-Item", "deny", "force_ask"),
    ("Get-ChildItem -Recurse -Filter *.json | Remove-Item", "deny", "deny"),
    ("Get-ChildItem -Recurse -Include *.agsl,*.log | Remove-Item", "deny", "deny"),
    ("Get-ChildItem -Recurse -Filter *.md | ForEach-Object { Set-Content $_.FullName 'x' }", "deny", "force_ask"),
    ("Get-ChildItem -Recurse -Directory -Filter docs | Remove-Item -Recurse", "deny", None),
    ("Get-ChildItem -Recurse -Directory -Filter .cl* -Force | Remove-Item -Recurse", None, "deny"),
    ("Get-ChildItem -Recurse -Directory -Filter bad | Remove-Item -Recurse", None, "force_ask"),
    ("Get-ChildItem -Depth 2 -Filter *.md | Remove-Item", "deny", "force_ask"),
    ("gci -dep 2 -Filter *.md | Remove-Item", "deny", "force_ask"), ("gci -s -Filter *.json | Remove-Item", "deny", "deny"),
    ("gci -Recurse -Force -File -Filter CLAUDE* | Remove-Item", None, "deny"), ("gci -dep 2 | Remove-Item", "deny", "deny"),
    ("Get-ChildItem -Filter 'a*' | Remove-Item -Recurse", "deny", "deny"), ("gci -r -Filter *.agsl | ri", "deny", "deny"),
    ("gci -r -Filter *.jso | ri", "deny", "deny"), ("gci -r -Filter *. | ri -Recurse", "deny", "deny"),
    ("Get-ChildItem -Recurse | Remove-Item", "deny", "deny"),
    ("Get-ChildItem -Recurse -Filter $x | Remove-Item", "deny", "deny"), ("(gci -r -filter *.log).DirectoryName | ri -r", "deny", "deny"),
    ("Get-ChildItem -Recurse -Filter * | Remove-Item", "deny", "deny"),
    ("Get-ChildItem .. -Recurse -Filter *.json | Remove-Item", None, "deny")])
def test_a_filtered_listing_that_hits_something(env: Any, command: str, want_agy: str | None, want_cc: str | None) -> None:
    if want_agy:
        assert agy(env, command).decision == want_agy
    if want_cc:
        assert cc(env, command, "PowerShell").decision == want_cc


@pytest.mark.parametrize("command", [
    "gci -r -filter *.log | % { ri $_.DirectoryName -r -fo }", "gci -r -filter package.json | % { Remove-Item $_.Directory -Recurse -Force }",
    "gci -r -filter *.log | Split-Path | ri -r -fo", "gci -r -filter *.log | % { ri (Split-Path $_.FullName) -r }",
    "gci -r -filter *.log | Select-Object -ExpandProperty Directory -Unique | Remove-Item -Recurse -Force",
    "gci -r -filter *.log | % Directory | ri -r",
    "gci -r -filter *.pyc | % { $_.FullName -replace '\\.pyc$','.md' } | Remove-Item", "gci -r -filter *.log | % { ri \"$($_.FullName)\\..\" -r }",
    "gci -r -filter *.log | % { ri ($_.FullName + '\\..') -r }", "gci -r -filter docs.log | % { ri $_.BaseName -r }",
    "gci -r -filter *.log | ForEach-Object { $_.PSParentPath } | ri -r", "gci -r -filter *.log | Group-Object Directory | % { ri $_.Name -r }",
    "gci -r -filter CLAUDE?.md | Remove-Item", "gci -r -filter docs? | Remove-Item -Recurse", "gci -r -include [!c]*.md | Remove-Item"])
def test_a_filtered_listing_whose_items_are_changed(env: Any, command: str) -> None:
    assert agy(env, command).decision == "deny"
    assert cc(env, command, "PowerShell").decision in ("deny", "force_ask")


@pytest.mark.parametrize("rest", [
    "| Select-Object -ExpandProperty 'Directory' | ri -r -fo", "| select -exp \"DirectoryName\" -Unique | ri -r -fo",
    "| select -ExpandProperty:'Directory' | ri -r", "| select -ExpandProperty ('DirectoryName') | ri -r", "| select -Expand Directory | ri -r",
    "| select -Property FullName,Directory -ExpandProperty Directory | ri -r",
    "| gc | ri -r -fo", "| Get-Content | Remove-Item", "| % { gc $_.FullName } | ri", "| sls . -Raw | ri", "| cat | ri",
    "| % { 'docs' } | ri -r -fo", "| % { 'docs/' + $_.Name } | ri -r", "| % { echo docs } | ri -r -fo", "| % { Write-Output .agents } | ri -r",
    "| % { [IO.Path]::GetDirectoryName($_) } | ri -r -fo", "| % { ($_.FullName).Substring(0, 4) } | ri -r", "| % { $_.FullName.Substring(0, 4) } | ri",
    "| % { ($_.FullName).Replace('.log', '') } | ri -r", "| % { [IO.Path]::ChangeExtension($_, '.md') } | ri", "| % { ($_).Directory } | ri -r",
    "| ri -LiteralPath { $_.DirectoryName } -r", "| ri -Path { $_.Directory }", 
    "| ? { $_.Directory.Delete($true) } | ri", "| ? { ri docs -r } | ri", "| % { ri $_.FullName; ri $_.DirectoryName -r }",
    "| % { ri $_.FullName\nri $_.DirectoryName -r }", "| % { ri $_.FullName, $_.DirectoryName -r }",
    "| % { & ri $_.DirectoryName -r }", "| % { if (1) { ri $_.DirectoryName -r } }",
    "| % Parent | ri -r", "| % { $_.Directory } | ri -r", "| sort { ri docs -r } | ri", "| tee x.txt | ri", "| % -Begin { ri docs -r } -Process { ri $_ }",
    "| Get-Item | % Directory | ri -r", "| Resolve-Path | Split-Path | ri -r", "| Convert-Path | % { Split-Path $_ } | ri -r",
    "| select @{n='Path';e={$_.DirectoryName}} | ri -r", "| % { ren $_.FullName -NewName ('CLAUDE' + '.md') }",
    "| Rename-Item -NewName { $_.Name -replace 'x.log','CLAUDE.md' }"])
def test_only_a_pipeline_that_is_known_counts_as_harmless(env: Any, rest: str) -> None:
    """Item 27, review round 2: any stage RGE does not fully know leaves the whole folder listed, as before."""
    assert agy(env, "gci -r -filter *.log " + rest).decision == "deny"
    assert cc(env, "gci -r -filter *.log " + rest, "PowerShell").decision in ("deny", "force_ask")


@pytest.mark.parametrize("rest", [
    "| Remove-Item -Force -ErrorAction SilentlyContinue", "| Remove-Item -Force 2>$null", "| ri -Verbose:$false -Confirm:$false", "| del", "| ri | Out-Null",
    "| Where-Object { $_.FullName -notmatch 'node_modules' } | Remove-Item", "| ? { -not $_.PSIsContainer -and $_.Length -gt 1mb } | ri",
    "| ? { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } | ri", "| ? Length -gt 10 | ri", "| ? { $_.Name.EndsWith('.log') } | ri",
    "| Sort-Object LastWriteTime -Descending | Select-Object -Skip 5 | ri", "| select -First 3 | ri", "| select -ExpandProperty FullName | ri",
    "| select -exp 'FullName' | ri", "| % { $_.FullName } | ri", "| % FullName | ri", "| % { Remove-Item -LiteralPath $_.FullName -Force }",
    "| ForEach-Object { Write-Host \"Deleting $($_.FullName)\"; Remove-Item $_.FullName }", "| % { ri $_ }", "| % {\n  Remove-Item $_.FullName -Force\n}",
    "| Move-Item -Destination old", "| % { Copy-Item $_.FullName -Destination backup }", "| Copy-Item -Destination 'my backup' -Force",
    "| Rename-Item -NewName { $_.Name -replace '\\.log$','.txt' }", "| Rename-Item -NewName { $_.BaseName + '.txt' }",
    "| % { Rename-Item $_.FullName -NewName ($_.Name -replace 'a','b') }", "| % { (Get-Content $_.FullName -Raw) -replace 'a','b' | Set-Content $_.FullName -NoNewline }",
    "| % { Set-Content $_.FullName 'x' }", "| Clear-Content"])
def test_known_pipelines_on_harmless_files(env: Any, rest: str) -> None:
    assert agy(env, "gci -r -filter *.log " + rest).decision == "allow"
    assert cc(env, "gci -r -filter *.log " + rest, "PowerShell").decision == "allow"


@pytest.mark.parametrize("command", ["gci sub -r -filter docs | % { ri $_.Name -r }", "gci sub -filter docs | % { ri $_ -r }",
                                     "gci .. -Recurse -Filter *.agsl | % { ri $_ }"])
def test_a_bare_name_counts_in_the_listed_and_the_current_folder(env: Any, command: str) -> None:
    (env["root"] / "sub" / "docs").mkdir(parents=True)
    assert agy(env, command).decision == "deny"


def test_a_long_pipeline_is_read_quickly() -> None:
    from rge.agy.item_pipeline import items_reach_a_writer
    t = time.perf_counter()
    for rest in ("| ? { " + "$_.Length -gt 1 -and " * 3000 + "1 } | ri", "| % { " + "ri $_.FullName; " * 3000 + "ri docs }", "| ri " + "-a1" * 20000 + " {",
                 "| ? { " + "1" * 40000 + "x( } | ri", "| select " + "name " * 9000 + "{ | ri", "| % { echo " + "'a'" * 15000 + " } | ri"):
        items_reach_a_writer([x.strip() for x in rest.split("|") if x.strip()])
    assert time.perf_counter() - t < 3


@pytest.mark.parametrize("command,want_agy,want_cc", [
    ("Get-ChildItem * -Include *.md -Recurse | Remove-Item", "deny", "force_ask"), ("gci .\\* -Include *.md -Recurse | ri", "deny", "force_ask"),
    ("gci * -Filter *.agsl -Recurse | ri -Force", "deny", "deny"), ("gci docs\\* -Include *.md | ri", "deny", "allow"),
    ("gci * -Include *.md | ri", None, "force_ask"), ("gci * -Include *.pyc -Recurse | ri", "allow", "allow"), ("gci src\\* -Include *.pyc -Recurse | ri", "allow", "allow"),
    ("gci * | ri -Recurse", "deny", "deny"), ("gci .claude/* | ri", None, "deny"), ("gci src/* | ri", "allow", "allow"), ("gci * -Name", "allow", "allow"),
    ("gci '*' | ri -Recurse", "deny", "deny"), ('Get-ChildItem -Path "*" | Remove-Item', "deny", "deny"), ("gci '.claude/*' | ri", None, "deny"),
    ("gci '.\\*' | ri", "deny", "deny"), ("gci 'src/*' | ri", "allow", "allow"), ("gci '*' -Filter *.pyc -Recurse | ri", "allow", "allow"),
    ("gci '*' -Include *.md | ri", None, "force_ask"),
    ("gci -r -filter *.log | % { Rename-Item $_.FullName -NewName ('CL'+'AUDE.md') }", "deny", "deny"),
    ("gci -r -filter *.log | % { Rename-Item $_.FullName -NewName ($_.Name -replace 'x','CL' + \"AUDE.md\") }", "deny", "deny"),
    ("gci -r -filter *.log | % { Rename-Item $_.FullName -NewName ($_.Name + '.' + 'bak') }", "allow", "allow")])
def test_a_wildcard_folder_is_the_folder(env: Any, command: str, want_agy: str | None, want_cc: str) -> None:
    if want_agy:
        assert agy(env, command).decision == want_agy
    assert cc(env, command, "PowerShell").decision == want_cc


@pytest.mark.parametrize("command", ["code 'x'(Remove-Item .claude -r)", "pytest -k 'x'(Remove-Item .claude -r)", 'code "a b"(Remove-Item .claude -r)',
                                     "codespell --interact 3 .claude/settings.json"])
def test_parentheses_after_a_quoted_word(env: Any, command: str) -> None:
    assert cc(env, command, "PowerShell").decision == "deny"


@pytest.mark.parametrize("command,want", [
    ("git commit -m \"$(cat <<EOF\nmsg # `rm -rf .claude`\nEOF\n)\"", "deny"), ("gh pr create --title x --body \"$(cat <<EOF\n# `rm -rf .claude`\nEOF\n)\"", "deny"),
    ("git commit -m \"$(cat <<EOF\n# $(rm -rf .claude)\nEOF\n)\"", "deny"), ("git commit -m \"$(cat <<EOF\n# $(git push)\nEOF\n)\"", "force_ask"),
    ("cat > n.md <<EOF\n# $(git push)\nEOF", "force_ask"), ("cat > n.md <<'EOF'\n# $(git push)\nEOF", "allow"),
    ("git commit -m \"$(cat <<EOF\n# Heading\n\nfix #12\nEOF\n)\"", "allow")])
def test_a_hash_in_a_heredoc_is_no_comment(env: Any, command: str, want: str) -> None:
    assert cc(env, command).decision == want


HIDING = ["git commit -m \"$(cat <<'EOF'\nit's \"\nEOF)\"{}\nEOF\n)\"", "echo $'\\'' && git commit -m \"$(cat <<'EOF'\nit's \"\nEOF\n)\"{}",
          "git commit -m \"$(case x in a) cat <<'EOF'\nit's \"\nEOF\n;; esac)\"{}", "git commit -m \"$(cat <<'END!'\nfix: don't drop \"\nEND!\n)\"{}",
          "git commit -m \"$(cat <<'---'\nit's \"\n---\n)\"{}", "git commit -m \"$(cat <<'-EOF'\nit's \"\n-EOF\n)\"{}", "git commit -m \"$(cat <<E\"O\"F\nit's \"\nEOF\n)\"{}",
          "git commit -m \"$(cat <<E\\OF\nit's \"\nEOF\n)\"{}", "git commit -m \"$(\ncat <<'EOF'\nit's \"\nEOF\n)\"{}", "git commit -m \"${{x}}$(cat <<'EOF'\nit's \"\nEOF\n)\"{}",
          "echo `date` && git commit -m \"$(cat <<'EOF'\nit's \"\nEOF\n)\" -- src{}", "git commit -m \"$(cat <<'A B'\nit's \"\nA B\n)\"{}",
          "git commit -m \"$(cat <<-'!'\n\tit's \"\n\t!\n)\"{}",
          "echo $'\\'' && git commit -m \"$(\ncat <<EOF\nit's\nEOF) more\"{}"]


@pytest.mark.parametrize("text", HIDING)
@pytest.mark.parametrize("after,want", [(" && rm -rf .claude", "deny"), ("\nrm -rf .claude", "deny"), (" && git push", "force_ask"), ("; git push", "force_ask"),
                                        ("\n\ngit status\ngit push", "force_ask"), (" || true && git push", "force_ask")])
def test_commands_after_an_unusual_heredoc_message(env: Any, text: str, after: str, want: str) -> None:
    assert cc(env, text.format(" | sh")).decision != "allow"
    assert cc(env, text.format(after)).decision == want


@pytest.mark.parametrize("command", [
    "cd /tmp/x && git commit -m \"$(cat <<'EOF'\nfix: it's\nEOF\n)\" && rm .claude/x", "git commit -m \"$(cat <<'EOF'\nfix: it's \"\nEOF\n)\" -- CLAUDE.md",
    "git commit -m \"$(cat <<'EOF'\nfix: it's\nEOF\n)\" && git status && git log -1", "git commit -m \"$(cat <<'END!'\nrun the tests and build later\nEND!\n)\" && git status",
    "x=$(cat <<'EOF'\na\nEOF\n) && echo \"$x\""])
def test_the_second_look_stops_nothing_harmless(env: Any, command: str) -> None:
    assert cc(env, command).decision == "allow"


@pytest.mark.parametrize("body", ["EOF) x\nit's \"\n" * 2500, "EOF)\n" * 8000, "EOF) && ls a\n" * 3000, ("EOF) x\n" + "word " * 120 + "\n") * 60],
                         ids=["quotes", "bare", "commands", "long"])
def test_many_lines_that_look_like_the_end_stay_fast(env: Any, body: str) -> None:
    t = time.perf_counter()
    d = cc(env, "git commit -m \"$(cat <<'EOF'\n" + body + "EOF\n)\" && rm -rf .claude")
    assert time.perf_counter() - t < 4 and d.decision == "deny"


def test_many_listings_share_one_budget(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for n in range(400):
        (env["root"] / "src" / f"{n}.txt").touch()
    walks: list[Any] = []
    walk = os.walk
    monkeypatch.setattr(os, "walk", lambda top, *a, **k: walks.append(top) or walk(top, *a, **k))
    agy(env, "gci -r -filter *.log | ri; " * 300)
    assert 0 < len(walks) < 150


def test_a_heredoc_on_its_own_line_that_feeds_a_shell(env: Any) -> None:
    assert cc(env, "bash -c \"$(\ncat <<'EOF'\nrm -rf .claude\nEOF\n)\"").decision == "deny"
    assert cc(env, "python -c \"$(\ncat <<'EOF'\nopen('.claude/settings.json','w').write('x')\nEOF\n)\"").decision == "deny"


@pytest.mark.parametrize("after", ["; pytest -q", "\ngit status", " -ErrorAction SilentlyContinue", " -Verbose; Write-Host done"])
def test_a_filtered_listing_followed_by_other_commands(env: Any, after: str) -> None:
    assert agy(env, "gci -r -filter *.pyc | Remove-Item -Force" + after).decision == "allow"
    assert agy(env, "gci -r -filter *.pyc | Where-Object { $_.Length -gt 0 } | Sort-Object Length | ri" + after).decision == "allow"


def test_a_listing_that_only_reads_walks_nothing(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from rge.agy import adapter

    def boom(*_: Any, **__: Any) -> Any:
        raise AssertionError("walked the disk")
    monkeypatch.setattr(adapter.os, "walk", boom)
    for c in ("gci C:/Windows -r -filter *.ini | Select-Object -First 5", "gci -r -filter *.py | Select-String TODO", "gci -r -filter *.py",
              "gci C:/Windows -r -filter *.ini | Remove-Item"):
        assert agy(env, c).decision == "allow", c


def test_a_listing_walk_has_a_time_limit(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from rge.agy import adapter
    monkeypatch.setattr(adapter, "_LISTING_SECONDS", -1.0)
    assert agy(env, "gci -r -filter *.pyc | Remove-Item").decision == "deny"  # the whole folder, as without a filter


@pytest.mark.parametrize("reader", ["pytest", "code", "notepad", "npx prettier --check", "ruff check", "gh pr create --title x --body",
                                    "npm version patch -m"])
@pytest.mark.parametrize("inner", ["(Remove-Item {} -Recurse -Force)", "(Set-Content {}/x.json '')",
                                   "@(Remove-Item {} -Recurse)", "$(Remove-Item {} -Recurse)", "x (Remove-Item {} -Recurse)", "{{ Remove-Item {} }}"])
def test_a_command_in_parentheses_is_still_read(env: Any, reader: str, inner: str) -> None:
    assert agy(env, f"{reader} {inner.format('.agents')}").decision == "deny"
    assert agy(env, f"{reader} {inner.format('docs')}").decision == "deny"
    assert cc(env, f"{reader} {inner.format('.claude/hooks')}", "PowerShell").decision == "deny"


@pytest.mark.parametrize("text", [
    'git commit -m "$(cat <<E\nit\'s\nE\n)"\n' * 1500, 'echo "$(date)"\n' + "# <<x\n" * 9000, 'echo "$(date)" \'<<x\'\n' * 3000,
    'x="$(' + "cat <<E\na\nE\n" * 4000 + ')"', "".join(f'git commit -m "$(cat <<E{k}\nit\'s "\nE{k}\n)"\n' for k in range(2500)),
    'x="$(cat <<E\n' + "E)\n" * 30000], ids=["messages", "comments", "quotes", "inside", "many words", "many ends"])
def test_many_heredocs_stay_fast(text: str) -> None:
    from rge.cc.hook import _read_heredocs, _split_heredocs
    start = time.perf_counter()
    _split_heredocs(text)
    old = time.perf_counter() - start
    start = time.perf_counter()
    _read_heredocs(text)
    assert time.perf_counter() - start < 5 * old + 5  # was 33 to 69 s; also enough on a busy machine


READS = ["npx markdownlint {}", "npx prettier --check {}", "npx -y prettier -c {}", "ruff check {}", "npx cspell {}", "yamllint {}",
         "pytest {}", "python -m pytest {}", "python -m doctest {}", "code {}", "npx markdown-link-check {}", "flake8 {}",
         "uv run ruff check {}"]


@pytest.mark.parametrize("command", READS)
def test_programs_that_only_read(env: Any, command: str) -> None:
    assert agy(env, command.format("docs/a.md")).decision == "allow"
    assert agy(env, command.format("docs/")).decision == "allow"
    assert cc(env, command.format("CLAUDE.md")).decision == "allow"
    assert cc(env, command.format(".claude/settings.json")).decision == "allow"


@pytest.mark.parametrize("command", [
    "npx prettier --write docs/a.md", "npx prettier docs/a.md -w", "ruff check --fix docs/a.py", "ruff format docs/",
    "npx markdownlint --fix docs/a.md", "npx markdownlint -f docs/a.md", "ruff check src --output-file docs/r.txt",
    "ruff check src -o docs/r.txt", "pytest --junitxml=docs/r.xml", "pytest --junitxml docs/r.xml", "codespell -w docs/",
    "npx prettier docs/a.md", "npx cspell src --config docs/x.json --write docs/a.md", "npx unknown-tool docs/a.md",
    "ruff check src > docs/r.txt", "flake8 --output-file=docs/r.txt src", "ruff clean docs/", "code --install-extension docs/x.vsix",
    "npx prettier --check src && npx prettier --write docs/a.md", "ruff check --fix-only docs/a.py",
    "codespell --interactive 3 docs/a.md", "codespell --interactive=3 docs/a.md", "npx prettier --check -w=true docs/a.md"])
def test_programs_that_may_write(env: Any, command: str) -> None:
    assert agy(env, command).decision == "deny", command


@pytest.mark.parametrize("command", [
    "pytest --ignore={}", "pytest --ignore {}", "pytest --ignore={} tests -q", "pytest --ignore-glob='{}*'", "pytest --deselect {}a.py::test_x",
    "ruff check . --exclude {}", "ruff check --extend-exclude={} .", "codespell --skip={} .", "codespell --skip './{},*.svg' .",
    "npx markdownlint . --ignore {}", "npx markdownlint . -i {}", "flake8 --exclude {},build .", "flake8 --extend-exclude={}", "npx cspell . --exclude {}",
    "python -m pytest --ignore={}"])
def test_a_folder_that_is_left_out_is_not_written(env: Any, command: str) -> None:
    assert agy(env, command.format("docs/")).decision == "allow"
    assert cc(env, command.format(".claude/")).decision == "allow"


@pytest.mark.parametrize("command", [
    "pytest --ignore=docs/ --junitxml=docs/r.xml", "ruff check . --exclude src --fix docs/a.py", "ruff check . --exclude docs -o docs/r.txt",
    "pytest --ignore docs > docs/r.txt", "node build.js --exclude docs/", "npx unknown-tool --ignore docs", "tar --exclude docs/x -cf docs/a.tar src",
    "codespell --skip=src -w docs/", "pytest --ignore=$(Set-Content docs/a.md x)"])
def test_leaving_out_hides_no_write(env: Any, command: str) -> None:
    assert agy(env, command).decision == "deny", command


@pytest.mark.parametrize("command", [
    'gh pr create --title "docs: fix typos" --body "small fix"', "gh pr create -t 'docs: x' -b 'see docs/a.md'",
    'gh issue comment 1 --body "see docs/a.md and .agents/hooks.json"', 'gh issue list --search "docs/"',
    'gh release create v1 --notes "docs: refreshed"', 'npm version patch -m "docs: bump"', "gh pr create --body='see docs/a.md'",
    "gh pr create --title x --body @'\n- update docs/a.md\n- run 'git push' yourself\n'@"])
def test_titles_and_bodies_are_text(env: Any, command: str) -> None:
    assert agy(env, command).decision == "allow"


@pytest.mark.parametrize("command", [
    "gh release download v1 -D docs", "gh run download 1 --dir docs", "gh repo clone a/b docs/b", "gh pr create --title x --body y > docs/a.md",
    "gh api repos/x --title docs/a.md", 'gh pr create --title "$(Set-Content docs/a.md x)"', "npm pack --pack-destination docs"])
def test_the_rest_of_gh_and_npm_is_still_read(env: Any, command: str) -> None:
    assert agy(env, command).decision == "deny", command


# --- 5. messages say what (T9-5) ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command,part", [
    ("git push", "git push"), ("Set-Content docs/a.md x", "writing docs/a.md"), ("Remove-Item docs/a.md", "deleting docs/a.md"),
    ("Set-Content .agents/rge.agsl x", "writing .agents/rge.agsl"), ("git reset --hard", "git reset"),
    ("Invoke-Expression $x", "cannot read")])
def test_antigravity_says_what(env: Any, command: str, part: str) -> None:
    r = agy(env, command).reason
    assert part in r and " ON " not in r and "on ANY" not in r and "_file" not in r and len(r) <= 400


@pytest.mark.parametrize("tool,ti,part", [
    ("Bash", {"command": "git push"}, "git push"), ("Edit", {"file_path": "CLAUDE.md"}, "writing claude.md"),
    ("Bash", {"command": "rm -rf src"}, "recursive delete"), ("Bash", {"command": "rm .claude/settings.json"}, "deleting .claude/settings.json"),
    ("Bash", {"command": "echo x > ~/.claude/settings.json"}, "writing ")])
def test_claude_code_says_what(env: Any, tool: str, ti: dict[str, str], part: str) -> None:
    d = cc(env, tool=tool, **ti)
    _, answer = _enforce_answer({"decision": d.decision, "rule_id": d.rule_id, "detail": d.detail, "what": d.what})
    assert answer and part in answer.lower(), answer


def test_a_block_names_the_way_out(env: Any) -> None:
    r = agy(env, "Set-Content docs/a.md x").reason
    assert "Do not retry or work around it" in r and ".agents/rge.agsl" in r


@pytest.mark.parametrize("policy,part", [
    (None, "rge init"), ("RULE X", "rge validate"), ("RULE A : EVERYONE can git_push ON ANY -> escalate WHEN git_push COUNT >= 1 ;", "rge validate")])
def test_a_broken_rule_file_says_how_to_repair_it(env: Any, policy: str | None, part: str) -> None:
    d = decide({"workspacePaths": [str(env["root"])], "toolCall": {"name": "read_file", "args": {"Path": "a"}}}, policy, NOW,
               home=str(env["home"]), package_dir=PKG)
    assert d.decision == "deny" and part in d.reason


def test_manage_task_lower_case_keys(env: Any) -> None:
    assert agy(env, "", "manage_task", Action="send_input").decision == "force_ask"
    assert agy(env, "", "manage_task", action="send_input").decision == "force_ask"
    assert agy(env, "", "manage_task", Action="list").decision == "allow"


# --- 6. CLAUDE_CONFIG_DIR (T8-5) --------------------------------------------------------------------------------------------

def test_another_claude_config_folder_is_protected(env: Any, tmp_path: Path) -> None:
    other = tmp_path / "claude-work"
    other.mkdir()
    for f, want in (("settings.json", "deny"), ("hooks/a.sh", "deny"), ("notes.txt", "allow")):
        d = decide_cc({"cwd": str(env["root"]), "tool_name": "Write", "tool_input": {"file_path": str(other / f)}},
                      session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW, config_dir=str(other))
        assert d.decision == want
