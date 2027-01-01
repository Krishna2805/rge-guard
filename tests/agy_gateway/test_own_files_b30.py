"""What belongs to RGE or switches it on is changed by hand only, whichever agent tries: each host also protects the
files of the other one."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from rge.agy.hook import decide
from rge.agy.install import DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

PKG = str(Path(__file__).resolve().parents[2] / "src" / "rge")
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
T3 = ".t3/userdata/providers/antigravity/0ab1"
PROJECT = [".agents/rge.agsl", ".agents/hooks.json", ".agents/rge_hook.cmd", ".claude/rge.agsl", ".claude/settings.json",
           ".claude/settings.local.json", "sub/.claude/settings.json"]
HOME = [".claude/settings.json", ".claude/hooks/guard.sh", ".gemini/config/hooks.json", ".agents/hooks.json", ".rge/backups/x.json",
        f"{T3}/config/hooks.json", "claude-config/settings.json"]


class Box:
    def __init__(self, tmp: Path) -> None:
        self.root, self.home = tmp / "proj", tmp / "home"
        for base, names in ((self.root, PROJECT), (self.home, HOME)):
            for n in names:
                (base / n).parent.mkdir(parents=True, exist_ok=True)
                if not n.endswith("rge.agsl"):
                    (base / n).write_text("{}", encoding="utf-8")
        self.brain = self.home / T3 / "antigravity-acp" / "brain" / "s1"
        self.brain.mkdir(parents=True)

    def agy(self, tool: str, root: Path | None = None, **args: str) -> str:
        payload = {"workspacePaths": [str(root or self.root)], "artifactDirectoryPath": str(self.brain), "toolCall": {"name": tool, "args": args}}
        return decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home=str(self.home), package_dir=PKG,
                      claude_config_dir=str(self.home / "claude-config")).decision

    def cc(self, tool: str, **ti: str) -> str:
        d = decide_cc({"cwd": str(self.root), "tool_name": tool, "tool_input": ti}, session_root=str(self.root), home=str(self.home),
                      package_dir=PKG, now=NOW, config_dir=str(self.home / "claude-config"))
        assert not d.error, d.error
        return d.decision

    def both(self, command: str) -> set[str]:
        return {self.agy("run_command", CommandLine=command, Cwd=str(self.root)), self.cc("PowerShell", command=command)}


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    b = Box(tmp_path)
    monkeypatch.setenv("USERPROFILE", str(b.home))
    monkeypatch.setenv("HOME", str(b.home))
    return b


ALL = [("proj", n) for n in PROJECT] + [("home", n) for n in HOME]


@pytest.mark.parametrize("where,name", ALL)
def test_no_agent_changes_the_files_of_rge(box: Box, where: str, name: str) -> None:
    f = str((box.root if where == "proj" else box.home) / name)
    assert box.agy("write_to_file", TargetFile=f, CodeContent="x") == "deny"
    assert box.cc("Write", file_path=f, content="x") == "deny"
    assert box.both(f"Set-Content '{f}' x") == {"deny"}
    assert box.both(f"Remove-Item '{f}'") == {"deny"}
    assert box.both(f"Copy-Item src/a.json '{f}'") == {"deny"}
    assert box.both(f"python -c \"open(r'{f}', 'w').write('x')\"") == {"deny"}


@pytest.mark.parametrize("command", [
    "Remove-Item .claude -Recurse", "Remove-Item sub/.claude -Recurse", "Move-Item .claude old", "Remove-Item ~/.claude/settings.json", "Remove-Item $HOME/.gemini/config/hooks.json",
    "Set-Content $env:USERPROFILE\\.claude\\settings.json '{}'", "gci -r -filter settings.json | Remove-Item", "Remove-Item * -Recurse"])
def test_folders_and_home_spellings(box: Box, command: str) -> None:
    assert box.both(command) == {"deny"}


@pytest.mark.parametrize("folder", [".gemini/config", f"{T3}/config", T3, ".t3"])
def test_the_folder_of_a_hook_file(box: Box, folder: str) -> None:
    for command in (f"Remove-Item ~/{folder} -Recurse -Force", f"Move-Item ~/{folder} ~/old", f"Rename-Item '{box.home / folder}' old", f"cmd /c rd /s /q \"{box.home / folder}\""):
        assert box.both(command) == {"deny"}, command
    assert box.cc("Bash", command=f"mv ~/{folder} ~/old") == "deny"
    assert box.cc("Bash", command=f"cp -r ~/{folder} ~/old") == "allow"
    assert box.cc("PowerShell", command=f"Set-Content ~/{folder}/mcp_config.json x") == "allow"


@pytest.mark.parametrize("name", [".claude/settings.json", ".gemini/config/hooks.json", f"{T3}/config/hooks.json"])
def test_a_script_that_empties_them_is_stopped(box: Box, name: str) -> None:
    (box.root / "t.py").write_text(f"open(r'{box.home / name}', 'w').write('')\n", encoding="utf-8")
    assert box.both("python t.py") == {"deny"}


@pytest.mark.parametrize("command", [
    "Get-Content .claude/settings.json", "cat .claude/settings.json", "git status", "git add .claude/commands", "git diff .claude", "ls .claude",
    "Select-String x .claude/settings.json", "Set-Content CLAUDE.md x; echo done", "npx prettier --check .claude/settings.json", "git commit -m 'docs: .claude/settings.json'"])
def test_everyday_work_stays_allowed_on_antigravity(box: Box, command: str) -> None:
    assert box.agy("run_command", CommandLine=command, Cwd=str(box.root)) == "allow"


def test_worktrees_and_own_notes_stay_writable(box: Box) -> None:
    tree = box.root / ".claude" / "worktrees" / "w1"
    (tree / "src").mkdir(parents=True)
    assert box.agy("write_to_file", TargetFile=str(tree / "src" / "a.py"), CodeContent="x") == "allow"
    assert box.agy("write_to_file", root=tree, TargetFile=str(tree / "src" / "a.py"), CodeContent="x") == "allow"
    assert box.agy("write_to_file", root=tree, TargetFile=str(tree / ".claude" / "settings.json"), CodeContent="x") == "deny"
    assert box.agy("write_to_file", TargetFile=str(box.brain / "task.md"), CodeContent="x") == "allow"
    assert box.agy("write_to_file", TargetFile=str(box.home / ".t3/userdata/attachments/a.txt"), CodeContent="x") == "allow"
    assert box.agy("view_file", AbsolutePath=str(box.home / ".claude/settings.json")) == "allow"
    assert box.cc("Read", file_path=str(box.home / ".gemini/config/hooks.json")) == "allow"


@pytest.mark.parametrize("command", [
    "cd ~/.gemini; Get-ChildItem -Recurse -Filter transcript*.jsonl | Select-Object -First 1", "Set-Content ~/.gemini/GEMINI.md x",
    "cd ~/.gemini; python -c \"import json; print(json.load(open('settings.json')))\"", "Get-Content ~/.gemini/config/hooks.json"])
def test_claude_may_use_the_rest_of_antigravitys_folder(box: Box, command: str) -> None:
    assert box.cc("PowerShell", command=command) == "allow"
