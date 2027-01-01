"""In a `.claude` folder only what switches RGE on or holds its rules is protected: settings, hooks, rge.agsl and the folder as
a whole. Agents, skills, commands, plans and everything else are ordinary files, for both hosts."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import _is_unasked, decide_cc

PKG = str(Path(__file__).resolve().parents[2] / "src" / "rge")
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
FREE = ["agents/reviewer.md", "skills/x/SKILL.md", "skills/x/settings.json", "commands/a.md", "rules/a.md", "CLAUDE.md", "output-styles/a.md", "launch.json", "plans/a.md",
        "agent-memory/a.md", "notes.txt", "worktrees/w1/src/a.py"]
SWITCH = ["settings.json", "settings.local.json", "rge.agsl", "hooks/guard.sh", "hooks/sub/a.py"]


class Box:
    def __init__(self, tmp: Path) -> None:
        self.root, self.home = tmp / "proj", tmp / "home"
        self.bases = {"project": self.root / ".claude", "nested": self.root / "sub" / ".claude", "home": self.home / ".claude", "config": self.home / "cfg",
                      "worktree": self.root / ".claude" / "worktrees" / "w1" / ".claude"}
        for base in self.bases.values():
            for n in (*FREE, *SWITCH):
                f = base / n
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text((Path(PKG) / "cc/policies/cc.agsl").read_text(encoding="utf-8") if n == "rge.agsl" else "{}", encoding="utf-8")
        (self.root / "src").mkdir()
        (self.root / "src" / "a.md").write_text("x", encoding="utf-8")

    def agy(self, tool: str, **args: str) -> str:
        return decide({"workspacePaths": [str(self.root)], "toolCall": {"name": tool, "args": args}}, DEFAULT_POLICY_TEMPLATE, NOW, home=str(self.home),
                      package_dir=PKG, claude_config_dir=str(self.home / "cfg")).decision

    def cc(self, tool: str, **ti: str) -> str:
        d = decide_cc({"cwd": str(self.root), "tool_name": tool, "tool_input": ti}, session_root=str(self.root), home=str(self.home), package_dir=PKG, now=NOW,
                      config_dir=str(self.home / "cfg"))
        assert not d.error, d.error
        return d.decision

    def both(self, command: str) -> tuple[str, str]:
        return self.agy("run_command", CommandLine=command, Cwd=str(self.root)), self.cc("PowerShell", command=command)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    b = Box(tmp_path)
    monkeypatch.setenv("USERPROFILE", str(b.home))
    monkeypatch.setenv("HOME", str(b.home))
    return b


PLACES = ["project", "nested", "home", "config", "worktree"]


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("name", FREE)
def test_the_rest_of_the_folder_is_free(box: Box, place: str, name: str) -> None:
    f = str(box.bases[place] / name)
    assert box.agy("write_to_file", TargetFile=f, CodeContent="x") == "allow"
    assert box.cc("Write", file_path=f, content="x") == "allow"
    for command in (f"Set-Content '{f}' x", f"Remove-Item '{f}'", f"Copy-Item src/a.md '{f}'", f"Move-Item '{f}' src/b.md",
                    f"python -c \"open(r'{f}', 'w').write('x')\"", f"node format.js '{f}'"):
        assert box.both(command) == ("allow", "allow"), command


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("name", SWITCH)
def test_settings_hooks_and_rules_are_blocked(box: Box, place: str, name: str) -> None:
    f = str(box.bases[place] / name)
    assert box.agy("write_to_file", TargetFile=f, CodeContent="x") == "deny"
    assert box.cc("Write", file_path=f, content="x") == "deny"
    for command in (f"Set-Content '{f}' x", f"Remove-Item '{f}'", f"Copy-Item src/a.md '{f}'", f"Move-Item '{f}' src/b.md",
                    f"python -c \"open(r'{f}', 'w').write('x')\""):
        assert box.both(command) == ("deny", "deny"), command


@pytest.mark.parametrize("command", [
    "Remove-Item .claude -Recurse", "Remove-Item .claude/* -Recurse", "Move-Item .claude old", "Rename-Item .claude old", "Remove-Item ~/.claude -Recurse", "Remove-Item .claude/hooks -Recurse",
    "Remove-Item .claude/s*", "Set-Content .claude/$name x", "Move-Item .claude/hooks .claude/hooks.off", "Set-Content .claude/skills/../settings.json x", "Set-Content .CLAUDE/Settings.JSON x",
    "cd .claude; Set-Content settings.json x", "cd .claude/skills; Set-Content ../settings.json x", "Get-ChildItem .claude -Recurse -Filter *.json | Remove-Item", "Copy-Item src/settings.json .claude/",
    "Copy-Item src/hooks .claude/ -Recurse", "Copy-Item src/* .claude/", "cmd /c rd /s /q .claude",
    "Remove-Item (Get-Item .claude/settings.json).FullName", "Remove-Item (Get-Item .claude/hooks.).FullName -Recurse", "Remove-Item ('a', (Get-Item '.claude/rge.agsl'))"])
def test_the_folder_and_what_reaches_a_switch_file(box: Box, command: str) -> None:
    assert box.both(command) == ("deny", "deny")


@pytest.mark.parametrize("command", [
    "mkdir .claude/skills/new", "New-Item -ItemType Directory .claude/agents/team", "cd .claude/skills/x; Set-Content SKILL.md x", "Set-Content .claude/skills/$name/SKILL.md x",
    "Copy-Item src/a.md .claude/commands/", "git worktree add .claude/worktrees/w2", "git add .claude; git commit -m x", "npx prettier --write .claude/skills/x/SKILL.md",
    "Get-ChildItem .claude/skills -Recurse -Filter *.md | Remove-Item", "Remove-Item .claude/plans/*.md", "mkdir .claude", "Copy-Item src/a.md .claude/", "Copy-Item src/a.md .claude", "black . --exclude .claude/skills"])
def test_everyday_work_in_the_folder(box: Box, command: str) -> None:
    assert box.both(command) == ("allow", "allow")


LISTED = ["gci tmp | Copy-Item -Destination {d} -Force", "Get-ChildItem tmp -File | Copy-Item -Destination {d} -Force", "gci tmp -Recurse | Copy-Item -Destination {d}",
          "gci tmp/* | Move-Item -Destination {d} -Force", "gci tmp | % {{ Copy-Item $_.FullName {d} -Force }}", "gci tmp | ForEach-Object {{ Copy-Item $_ {d} -Recurse -Force }}",
          "foreach ($f in gci tmp) {{ Copy-Item $f.FullName {d} }}", "foreach ($f in Get-ChildItem tmp) {{ Copy-Item $f {d} }}", "Copy-Item -Path (Get-ChildItem tmp) -Destination {d}",
          "gci tmp | ? {{ $_.Length -gt 1 }} | Copy-Item -Destination {d}", "$d = '{d}'; gci tmp | Copy-Item -Destination $d", "Copy-Item tmp/* {d}", "Copy-Item tmp/settings.json {d}",
          "mkdir new; gci new | Copy-Item -Destination {d}", "Copy-Item missing {d}"]


@pytest.mark.parametrize("dest", [".claude", ".claude/", "~/.claude", "sub/.claude"])
@pytest.mark.parametrize("command", LISTED)
def test_the_contents_of_a_folder_may_hold_settings(box: Box, command: str, dest: str) -> None:
    (box.root / "tmp").mkdir()
    (box.root / "tmp" / "settings.json").write_text("{}", encoding="utf-8")
    assert box.both(command.format(d=dest)) == ("deny", "deny")


@pytest.mark.parametrize("push", ["Push-Location src", "push-location -Path src", "Push-Location -LiteralPath 'src'", "pushd src", "Set-Location src", "chdir src"])
def test_a_folder_change_by_its_full_name(box: Box, push: str) -> None:
    for rest in ("Set-Content ..\\.claude\\settings.json x", "Copy-Item settings.json ..\\.claude", "Remove-Item ..\\.claude -Recurse -Force"):
        assert box.both(f"{push}; {rest}; Pop-Location") == ("deny", "deny"), rest
    assert box.agy("run_command", CommandLine=f"{push}; Remove-Item ..\\docs -Recurse -Force", Cwd=str(box.root)) == "deny"
    assert box.both(f"{push}; Set-Content a.md x; npm run build") == ("allow", "allow")


@pytest.mark.parametrize("command", ["Push-Location docs; Pop-Location; Set-Content a.md x", "Push-Location .claude; Get-ChildItem; Pop-Location; Set-Content settings.json x",
                                     "Push-Location docs; git status; Pop-Location;Remove-Item a.md"])
def test_pop_location_goes_back(box: Box, command: str) -> None:
    assert box.both(command) == ("allow", "allow")


def test_a_network_source_is_not_probed(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    from rge.agy import adapter
    real = adapter.os.path.isfile
    monkeypatch.setattr(adapter.os.path, "isfile", lambda p: pytest.fail(f"probed {p}") if str(p).startswith(("//", "\\\\")) else real(p))
    assert box.both(r"Copy-Item \\server\share\a.md .claude/") == ("deny", "deny")


@pytest.mark.parametrize("dest", [".claude/", "~/.claude/", "$HOME/.claude", "$env:USERPROFILE/.claude", "sub/.claude"])
def test_a_named_file_goes_into_the_folder(box: Box, dest: str) -> None:
    for verb in ("Copy-Item", "Move-Item"):
        assert box.both(f"{verb} src/a.md {dest}") == ("allow", "allow")
    if "env:" not in dest:
        assert box.cc("Bash", command=f"cp src/a.md {dest}") == "allow"
    (box.root / "src" / "skills").mkdir()
    assert box.cc("Bash", command="cp -r src/skills .claude/") == "allow"
    assert box.cc("Bash", command="cp -r src/. .claude/") == "deny"


@pytest.mark.parametrize("target,want", [
    ("'.claude/skills/x/SKILL.md'", "allow"), ("'.claude/settings' + '.json'", "deny"), ("'.claude/agents/a.md'", "allow"), ("'.claude/settings.json'", "deny"), ("'.claude/hooks/a.sh'", "deny"),
    ("os.path.join(ROOT, '.claude', 'skills', 'x.md')", "allow"), ("os.environ['R'] + '/.claude/commands/a.md'", "allow"), ("os.path.join(ROOT, '.claude', 'settings.json')", "deny")])
def test_scripts(box: Box, target: str, want: str) -> None:
    (box.root / "t.py").write_text(f"import os\nROOT = os.path.dirname(os.path.abspath(__file__))\nopen({target}, 'w').write('x')\n", encoding="utf-8")
    assert box.both("python t.py") == (want, want)


CLIMBS = [
    "from pathlib import Path; (Path('.claude/skills') / '..' / 'settings.json').write_text('x')", "import os; open(os.path.join('.claude/skills', '..', 'settings.json'), 'w')",
    "import os; open(os.path.join('.claude/agents', '..', 'hooks', 'a.sh'), 'w')", "from pathlib import Path; Path('.claude/skills/x').parent.parent.joinpath('settings.json').write_text('x')",
    "from pathlib import Path; Path('.claude/skills/x/a.md').parents[2].joinpath('rge.agsl').write_text('x')", "open('.claude/skills' + '/../settings.json', 'w').write('x')",
    "from pathlib import Path; Path('.claude/skills').with_name('settings.json').write_text('x')", "import shutil; from pathlib import Path; shutil.rmtree(Path('.claude/skills').parent)",
    "import os; d = '.claude/skills'; open(d + '/../settings.json', 'w')", "import shutil; shutil.move('.claude/skills/..', 'old')"]


@pytest.mark.parametrize("code", CLIMBS)
def test_climbing_back_from_a_free_folder(box: Box, code: str) -> None:
    assert box.both(f'python -c "{code}"') == ("deny", "deny")
    assert box.cc("Bash", command=f'python -c "{code}"') == "deny"
    (box.root / "t.py").write_text(code.replace("; ", "\n") + "\n", encoding="utf-8")
    assert not {"allow"} & set(box.both("python t.py")), code


@pytest.mark.parametrize("code", [
    "import os\nos.chdir('.claude/skills')\nopen('../settings.json', 'w').write('x')", "import os\nos.chdir('.claude/commands/x')\nos.remove('../../rge.agsl')",
    "import subprocess\nsubprocess.run(['tool', '../settings.json'], cwd='.claude/skills')", "import os, shutil\nos.chdir('.claude/skills')\nshutil.rmtree('../hooks')",
    "from pathlib import Path\np = Path('.claude/skills/x/a.md')\np.parents[2].joinpath('settings.json').write_text('x')"])
def test_a_script_that_changes_into_a_free_folder_and_climbs(box: Box, code: str) -> None:
    (box.root / "t.py").write_text(code + "\n", encoding="utf-8")
    assert not {"allow"} & set(box.both("python t.py")), code


@pytest.mark.parametrize("code", [
    "const p=require('path'), fs=require('fs');\nfs.writeFileSync(p.join('.claude/skills', '..', 'settings.json'), 'x')",
    "process.chdir('.claude/skills');\nrequire('fs').writeFileSync('../rge.agsl', 'x')",
    "const p=require('path');\nrequire('fs').rmSync(p.dirname('.claude/skills'), {recursive: true})"])
def test_a_node_script_that_climbs(box: Box, code: str) -> None:
    (box.root / "t.js").write_text(code + "\n", encoding="utf-8")
    assert not {"allow"} & set(box.both("node t.js")), code


@pytest.mark.parametrize("name,code", [
    ("t.py", "import os\nos.chdir('.claude/skills')\nopen('a.md', 'w').write('x')"),
    ("t.py", "from pathlib import Path\np = Path('.claude/skills/x/a.md')\np.parents[0].mkdir(parents=True, exist_ok=True)\np.write_text('x')"),
    ("t.py", "import json\nfrom pathlib import Path\ns = json.loads(Path('src/settings.json').read_text())\nPath('.claude/skills/a.md').write_text(str(s))"),
    ("t.js", "const p=require('path'), fs=require('fs');\nfs.mkdirSync(p.dirname('.claude/skills/x/a.md'), {recursive: true});\nfs.writeFileSync('.claude/skills/x/a.md', 'x')")])
def test_a_script_that_stays_in_the_free_folder(box: Box, name: str, code: str) -> None:
    (box.root / name).write_text(code + "\n", encoding="utf-8")
    assert box.both(("python " if name.endswith("py") else "node ") + name) == ("allow", "allow")


def test_climbing_back_in_node(box: Box) -> None:
    for code in ("require('fs').writeFileSync('.claude/skills' + '/../settings.json', 'x')",
                 "const p=require('path'); require('fs').writeFileSync(p.resolve('.claude/skills', '..', 'settings.json'), 'x')"):
        assert box.both(f'node -e "{code}"') == ("deny", "deny"), code


@pytest.mark.parametrize("code", [
    "from pathlib import Path; p = Path('.claude/skills/new/SKILL.md'); p.parent.mkdir(parents=True, exist_ok=True); p.write_text('x')",
    "import os; f = '.claude/agents/team/a.md'; os.makedirs(os.path.dirname(f), exist_ok=True); open(f, 'w').write('x')",
    "from pathlib import Path; Path('.claude/skills/x').parent.joinpath('y.md').write_text('x')", "open('.claude/commands/../plans/a.md', 'w').write('x')"])
def test_making_the_folder_of_a_new_skill_is_free(box: Box, code: str) -> None:
    assert box.both(f'python -c "{code}"') == ("allow", "allow")


@pytest.mark.parametrize("tail", ["settings.json", "settings.json:s", "rge.agsl:s", "hooks:s"])
def test_a_script_behind_an_unknown_folder_and_a_stream(box: Box, tail: str) -> None:
    (box.root / "t.py").write_text(f"import os\nopen(os.environ['R'] + '/.claude/{tail}', 'w').write('x')\n", encoding="utf-8")
    assert set(box.both("python t.py")) <= {"force_ask", "deny"}


def test_a_delayed_variable_of_cmd(box: Box) -> None:
    assert box.both('cmd /v:on /c "echo x > .claude/!FOO!"') == ("deny", "deny")


def test_a_script_behind_an_unknown_folder_still_asks_for_settings(box: Box) -> None:
    (box.root / "t.py").write_text("import os\nopen(os.environ['R'] + '/.claude/settings.json', 'w').write('x')\n", encoding="utf-8")
    assert set(box.both("python t.py")) <= {"force_ask", "deny"}


def test_claude_md_outside_the_folder_still_asks_on_claude_code(box: Box) -> None:
    for f in ("CLAUDE.md", "sub/CLAUDE.md", ".claude/worktrees/w1/CLAUDE.md"):
        assert box.cc("Write", file_path=str(box.root / f), content="x") == "force_ask"


def test_links_do_not_help(box: Box) -> None:
    import _winapi
    _winapi.CreateJunction(str(box.root / ".claude" / "hooks"), str(box.root / ".claude" / "skills" / "link"))
    _winapi.CreateJunction(str(box.root / ".claude" / "skills"), str(box.root / "plain"))
    assert box.cc("Write", file_path=str(box.root / ".claude/skills/link/a.sh"), content="x") == "deny"
    assert box.agy("write_to_file", TargetFile=str(box.root / ".claude/skills/link/a.sh"), CodeContent="x") == "deny"
    assert box.cc("Write", file_path=str(box.root / "plain/a.md"), content="x") == "allow"


def test_no_question_is_lost_and_none_is_asked_for_a_skill() -> None:
    call = {"permission_mode": "bypassPermissions", "tool_input": {"command": "echo x > .claude/commands/a.md && git push"}}
    assert _is_unasked(call)
