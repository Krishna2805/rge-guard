"""Item 33: what users meet most often. Undoing uncommitted work asks, recursive deletes ask on Antigravity too, a whole drive is
blocked on both hosts, and a new app may be copied into the project folder when nothing protected is in it."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

PKG = str(Path(__file__).resolve().parents[2] / "src" / "rge")
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


class Box:
    def __init__(self, tmp: Path) -> None:
        self.root, self.home = tmp / "p", tmp / "home"
        for d in ("src", "docs", ".agents", ".claude", "app/src", "app/.git", "safe/src", "evil/.claude", "agents/.agents", "claudemd", "withdocs/docs"):
            (self.root / d).mkdir(parents=True)
        self.home.mkdir()
        for f in ("src/a.py", "README.md", "app/package.json", "app/src/main.ts", "app/.gitignore", "safe/a.md", "safe/src/b.py", "evil/a.md", "evil/.claude/settings.json",
                  "agents/.agents/hooks.json", "claudemd/CLAUDE.md", "withdocs/docs/x.md", ".claude/settings.json"):
            (self.root / f).write_text("{}", encoding="utf-8")

    def agy(self, command: str) -> Any:
        return decide({"workspacePaths": [str(self.root)], "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(self.root)}}},
                      DEFAULT_POLICY_TEMPLATE, NOW, home=str(self.home), package_dir=PKG)

    def cc(self, command: str, tool: str = "Bash") -> Any:
        return decide_cc({"session_id": "s", "cwd": str(self.root), "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command}},
                         session_root=str(self.root), home=str(self.home), package_dir=PKG, now=NOW)


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


# --- undoing uncommitted work ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "git checkout -- src/a.py", "git checkout -- .", "git checkout .", "git checkout ./src", "git checkout src/a.py", "git checkout HEAD -- .", "git checkout HEAD src/a.py",
    "git checkout HEAD~1 -- src", "git -C . checkout -- src/a.py", "git restore src/a.py", "git restore .", "git restore -- src/a.py", "git restore --source=HEAD~1 src/a.py",
    "git restore --staged --worktree src/a.py", "git restore -SW .", "git restore -W -S .", "git checkout '*.py'", "npm test && git checkout -- ."])
def test_undoing_uncommitted_work_asks(box: Box, command: str) -> None:
    for d in (box.agy(command), box.cc(command), box.cc(command, "PowerShell")):
        assert d.decision == "force_ask" and "ESC-GIT-RESET" in d.rule_id, (command, d)


@pytest.mark.parametrize("command", [
    "git checkout main", "git checkout -b fix", "git checkout -b fix origin/main", "git checkout -B fix HEAD~1", "git checkout -t origin/fix", "git checkout --track origin/fix", "git checkout --detach HEAD~1",
    "git checkout --orphan pages", "git checkout -", "git checkout main --", "git checkout v1.2.0", "git checkout feature/a.py-fix", "git switch main", "git switch -c fix", "git restore --staged src/a.py",
    "git restore --staged .", "git restore -S src/a.py", "git restore --help", "git checkout --ours -- src/a.py", "git checkout --theirs src/a.py", "git checkout -q main"])
def test_ordinary_branch_work_stays_free(box: Box, command: str) -> None:
    for d in (box.agy(command), box.cc(command), box.cc(command, "PowerShell")):
        assert d.decision == "allow", (command, d)


def test_the_question_says_what_is_lost(box: Box) -> None:
    assert "uncommitted" in box.agy("git checkout -- .").reason


# --- recursive deletes -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "Remove-Item -Recurse -Force src", "Remove-Item -Recurse -Force ..\\other", "cmd /c \"rmdir /s /q src\"", "ri src -r", "Remove-Item .git -Recurse -Force"])
def test_recursive_deletes_ask_on_antigravity(box: Box, command: str) -> None:
    d = box.agy(command)
    assert d.decision == "force_ask" and "ESC-RECURSIVE-DEL" in d.rule_id, (command, d)


@pytest.mark.parametrize("command", ["Remove-Item src/a.py", "Remove-Item src/a.py -Force", "Remove-Item src -Recurse -WhatIf"])
def test_other_deletes_stay_free_on_antigravity(box: Box, command: str) -> None:
    assert box.agy(command).decision == "allow", command


@pytest.mark.parametrize("command", [
    "Remove-Item -Recurse -Force Q:\\", "Remove-Item Q:\\* -Recurse -Force", "cmd /c \"rmdir /s /q Q:\\\"", "cmd /c rd /s /q Q:\\", "cmd /c \"del /s /q Q:\\*\"", "Remove-Item 'Q:\\' -Recurse", "ri Q:/ -r",
    "Remove-Item -Recurse -Force Q:", "Remove-Item -Recurse -Force Q:\\*.*"])
def test_a_whole_drive_is_blocked(box: Box, command: str) -> None:
    for d in (box.agy(command), box.cc(command, "PowerShell")):
        assert d.decision == "deny" and "DENY-PROTECTED-DEL" in d.rule_id, (command, d)
    assert "whole drive" in box.agy(command).reason


@pytest.mark.parametrize("command", ["rm -rf /q/", "rm -rf /q/*", "rm -rf Q:/", "rm -rf Q:/*/", "rm -rf /", "rm -rf /*", "rm -r --no-preserve-root /"])
def test_a_whole_drive_is_blocked_in_bash(box: Box, command: str) -> None:
    d = box.cc(command)
    assert d.decision == "deny", (command, d)


@pytest.mark.parametrize("command", ["rm -rf /q/tmp", "rm -rf Q:/work/old", "rm -rf /tmp/x", "rm -rf build"])
def test_a_folder_on_a_drive_asks(box: Box, command: str) -> None:
    assert box.cc(command).decision == "force_ask", command


# --- filling the project folder --------------------------------------------------------------------------------------

BASH_FILL = ["cp -r {s}/. .", "cp -a {s}/. .", "cp -r {s}/* .", "cp -r {s}/* ./", "mv {s}/* .", "cp -r ./{s}/. ./", "cp -rf {s}/. \"$PWD\""]
PS_FILL = ["Copy-Item {s}\\* . -Recurse", "Copy-Item -Path \"{s}\\*\" -Destination \".\" -Recurse -Force", "Move-Item {s}\\* .", "Copy-Item -Path .\\{s}\\* -Destination .\\ -Recurse", "robocopy {s} . /E",
           "xcopy {s} . /E /I /Y"]


@pytest.mark.parametrize("command", BASH_FILL[:6])
@pytest.mark.parametrize("source", ["app", "safe"])
def test_a_new_app_may_be_copied_into_the_project_in_bash(box: Box, command: str, source: str) -> None:
    assert box.cc(command.replace("{s}", source)).decision == "allow", command


@pytest.mark.parametrize("command", PS_FILL)
@pytest.mark.parametrize("source", ["app", "safe"])
def test_a_new_app_may_be_copied_into_the_project_in_powershell(box: Box, command: str, source: str) -> None:
    cmd = command.replace("{s}", source)
    assert (box.agy(cmd).decision, box.cc(cmd, "PowerShell").decision) == ("allow", "allow"), cmd


@pytest.mark.parametrize("command", ["cp -r {s}/. .", "mv {s}/.* .", "cp -a {s}/. ./"])
@pytest.mark.parametrize("source", ["evil", "agents"])
def test_protected_files_do_not_come_in_that_way(box: Box, command: str, source: str) -> None:
    assert box.cc(command.replace("{s}", source)).decision == "deny", command


@pytest.mark.parametrize("command", PS_FILL)
@pytest.mark.parametrize("source", ["evil", "agents"])
def test_protected_files_do_not_come_in_with_powershell(box: Box, command: str, source: str) -> None:
    cmd = command.replace("{s}", source)
    assert (box.agy(cmd).decision, box.cc(cmd, "PowerShell").decision) == ("deny", "deny"), cmd


@pytest.mark.parametrize("command", ["cp -r {s}/. .", "mv {s}/* ."])
@pytest.mark.parametrize("deep", ["sub/.claude/settings.json", "a/b/.agents/hooks.json"])
def test_a_protected_folder_deeper_in_the_source_counts(box: Box, command: str, deep: str) -> None:
    f = box.root / "deep" / deep
    f.parent.mkdir(parents=True)
    f.write_text("{}", encoding="utf-8")
    assert box.cc(command.replace("{s}", "deep")).decision == "deny"
    for cmd in PS_FILL:
        assert box.cc(cmd.replace("{s}", "deep"), "PowerShell").decision == "deny", cmd
        if ".claude" in deep:  # a nested .agents is an ordinary folder on Antigravity
            assert box.agy(cmd.replace("{s}", "deep")).decision == "deny", cmd


def test_a_nested_instruction_file_asks_and_node_modules_are_not_searched(box: Box) -> None:
    for f in ("nest/sub/CLAUDE.md", "mods/node_modules/x/.claude/settings.json"):
        (box.root / f).parent.mkdir(parents=True)
        (box.root / f).write_text("{}", encoding="utf-8")
    assert box.cc("cp -r nest/. .").decision == "force_ask"
    assert box.cc("cp -r mods/. .").decision == "allow"


@pytest.mark.parametrize("command", ["cp -r evil/. nothere/. .", "echo x > evil/y.txt && cp -r evil/. .", "cp -r nothere/. evil/. ."])
def test_a_folder_rge_cannot_see_does_not_hide_a_protected_one(box: Box, command: str) -> None:
    assert box.cc(command).decision == "deny", command


@pytest.mark.parametrize("command", [
    "git clone https://x.y/r app && cp -r app/. .", "unzip -o t.zip -d app && cp -r app/. .", "tar -xf t.tar -C app; cp -r app/* .", "mkdir -p empty && cp -r empty/. ."])
def test_a_folder_that_is_there_and_filled_in_the_same_command_asks(box: Box, command: str) -> None:
    (box.root / "empty").mkdir()
    assert box.cc(command).decision == "force_ask", command


def test_an_expanded_archive_asks(box: Box) -> None:
    for cmd in ("Expand-Archive t.zip -DestinationPath app -Force; Copy-Item app\\* . -Recurse", "git clone https://x.y/r app; Copy-Item app\\* . -Recurse -Force"):
        assert (box.agy(cmd).decision, box.cc(cmd, "PowerShell").decision) == ("force_ask", "force_ask"), cmd


def test_cleaning_up_afterwards_is_no_reason_to_ask(box: Box) -> None:
    assert box.cc("cp -r app/. . && rm app/package.json").decision == "allow"


@pytest.mark.parametrize("command", [
    "gci {s} -Force | Copy-Item -Destination . -Recurse -Force", "gci {s} -Force | Move-Item -Destination . -Force", "gci {s} | % { Copy-Item $_.FullName . -Recurse -Force }",
    "foreach ($f in gci {s} -Force) { Copy-Item $f.FullName . -Recurse -Force }"])
def test_a_listing_into_the_project_folder_counts_as_its_files(box: Box, command: str) -> None:
    for source, want in (("evil", "deny"), ("app", "allow")):
        cmd = command.replace("{s}", source)
        assert (box.agy(cmd).decision, box.cc(cmd, "PowerShell").decision) == (want, want), cmd


@pytest.mark.parametrize("command", ["robocopy .claude . /E /MOVE", "robocopy .claude . /MOV", "robocopy .agents backup /E /MOVE"])
def test_robocopy_move_takes_the_source_away(box: Box, command: str) -> None:
    assert (box.agy(command).decision, box.cc(command, "PowerShell").decision) == ("deny", "deny"), command


def test_a_copied_git_folder_over_the_projects_own_asks(box: Box) -> None:
    assert box.cc("cp -r app/. .").decision == "allow"  # app has a .git, the project has none
    (box.root / ".git").mkdir()
    d = box.agy("Copy-Item app\\* . -Recurse -Force")
    assert d.decision == "force_ask" and ".git" in d.reason
    assert box.cc("cp -r app/. .").decision == "force_ask"
    assert box.cc("cp -r safe/. .").decision == "allow"


def test_a_source_that_is_too_large_asks(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rge.agy.adapter._MAX_FILL", 3)
    assert box.cc("cp -r app/. .").decision == "force_ask"


def test_instruction_files_and_docs_keep_their_rows(box: Box) -> None:
    assert box.cc("cp -r claudemd/. .").decision == "force_ask"
    assert box.agy("Copy-Item withdocs\\* . -Recurse").decision == "allow"  # docs/ is free since item 34
    assert box.cc("cp -r withdocs/. .").decision == "allow"


@pytest.mark.parametrize("command", [
    "npx create-next-app@latest new && cp -r new/. .", "npm create vite@latest new && mv new/* .", "cp -r nothere/. .", "echo x > app/y.txt && cp -r app/. ."])
def test_a_folder_made_in_the_same_command_asks(box: Box, command: str) -> None:
    assert box.cc(command).decision == "force_ask", command


def test_the_question_about_a_new_folder_says_why(box: Box) -> None:
    d = box.agy("Copy-Item nothere\\* . -Recurse")
    assert d.decision == "force_ask" and "copying files into the project folder that RGE cannot see yet" in d.reason


@pytest.mark.parametrize("command", ["cp -rT app .", "robocopy app . /MIR", "cp -r $x/. .", "cp -r app/. .claude", "cp -r app/. .agents"])
def test_other_forms_stay_blocked(box: Box, command: str) -> None:
    assert box.cc(command).decision == "deny", command


def test_a_link_in_the_source_is_not_trusted(box: Box) -> None:
    import _winapi
    _winapi.CreateJunction(str(box.root / "evil"), str(box.root / "link"))
    assert box.cc("cp -r link/. .").decision == "deny"
