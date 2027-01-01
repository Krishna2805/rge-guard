"""Item 37, found in the last test before the release: activating a Python environment does not ask, dot-sourced scripts and script
blocks are read, `find` that deletes sees protected files, and code inside a free `.claude` folder cannot climb to the switch files."""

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

# the parts of Python's own Scripts\Activate.ps1 that go deepest
ACTIVATE = """
function global:deactivate ([switch]$NonDestructive) {
    if (Test-Path -Path Env:_OLD_VIRTUAL_PATH) {
        Copy-Item -Path Env:_OLD_VIRTUAL_PATH -Destination Env:PATH
        Remove-Item -Path Env:_OLD_VIRTUAL_PATH
    }
    if (-not $NonDestructive) {
        Remove-Item -Path function:deactivate
    }
}
if ($Prompt) {
    Write-Verbose "Prompt specified as argument, using '$Prompt'"
}
else {
    if ($pyvenvCfg -and $pyvenvCfg['prompt']) {
        Write-Verbose "  Setting based on value in pyvenv.cfg='$($pyvenvCfg['prompt'])'"
        $Prompt = $pyvenvCfg['prompt'];
    }
    else {
        Write-Verbose "  Got leaf-name of $VenvDir='$(Split-Path -Path $venvDir -Leaf)'"
        $Prompt = Split-Path -Path $venvDir -Leaf
    }
}
deactivate -nondestructive
$env:VIRTUAL_ENV = $VenvDir
"""


class Box:
    def __init__(self, tmp: Path) -> None:
        self.root, self.home = tmp / "p", tmp / "home"
        self.home.mkdir(parents=True)
        for f, text in {
            ".claude/settings.json": "{}", ".claude/hooks/a.sh": "x", ".agents/rge.agsl": "x", ".agents/hooks.json": "{}", "src/a.py": "x", "src/a.pyc": "x", "build/out.js": "x", "README.md": "x",
            "package.json": "{}", "venv/Scripts/Activate.ps1": ACTIVATE, "common.ps1": "function Hello { Write-Output 'hi' }\n$x = 1\n", "push.ps1": "git push origin main\n",
            "wipe.ps1": "Remove-Item -Recurse -Force src\n", "set.ps1": "Set-Content -Path '.claude/settings.json' -Value '{}'\n", "nested.ps1": ". .\\push.ps1\n", ".claude/skills/x/SKILL.md": "x",
        }.items():
            self.file(f, text)

    def file(self, rel: str, text: str) -> None:
        (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.root / rel).write_text(text, encoding="utf-8")

    def agy(self, command: str, cwd: str = "") -> Any:
        c = str(self.root / cwd)
        return decide({"workspacePaths": [str(self.root)], "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": c}}},
                      DEFAULT_POLICY_TEMPLATE, NOW, home=str(self.home), package_dir=PKG)

    def cc(self, command: str, tool: str = "Bash", cwd: str = "") -> Any:
        return decide_cc({"session_id": "s", "cwd": str(self.root / cwd), "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command}},
                         session_root=str(self.root), home=str(self.home), package_dir=PKG, now=NOW)

    def ps(self, command: str, cwd: str = "") -> list[Any]:
        """The two places where PowerShell runs."""
        return [self.agy(command, cwd), self.cc(command, "PowerShell", cwd)]

    def all(self, command: str, cwd: str = "") -> list[Any]:
        return [*self.ps(command, cwd), self.cc(command, "Bash", cwd)]


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


# --- Python environments and helpers ----------------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    ".\\venv\\Scripts\\Activate.ps1", "venv\\Scripts\\Activate.ps1", "& .\\venv\\Scripts\\Activate.ps1", ". .\\venv\\Scripts\\Activate.ps1", ".\\venv\\Scripts\\Activate.ps1; python -m pytest",
    ". .\\venv\\Scripts\\Activate.ps1; pip install -r requirements.txt", "powershell -ExecutionPolicy Bypass -File .\\venv\\Scripts\\Activate.ps1", ".\\venv\\Scripts\\activate"])
def test_switching_on_an_environment_does_not_ask(box: Box, command: str) -> None:
    for d in box.ps(command):
        assert d.decision == "allow", (command, d)


@pytest.mark.parametrize("command", [
    ". .\\common.ps1", ". ./common.ps1; Hello", ". $PROFILE", ". \"$PSScriptRoot\\common.ps1\"", ". .\\not-there.ps1", ". { Get-Date }", "& { Get-ChildItem src }", "powershell -Command \"& { Get-Date }\"",
    "powershell -NoProfile -Command \"& { param($a) Write-Output $a } 5\"", "Get-ChildItem . -Filter *.py", "npx eslint .",
    "& { Get-Content .claude/settings.json }", "& { cd src; Get-ChildItem }"])
def test_harmless_helpers_and_blocks_stay_free(box: Box, command: str) -> None:
    for d in box.ps(command):
        assert d.decision == "allow", (command, d)


def test_deep_commands_still_ask(box: Box) -> None:
    box.file("deep.ps1", "if ($a) { if ($b) { Write-Output \"$(Remove-Item src/a.py; Split-Path $c)\" } }\n")
    box.file("deep2.ps1", "if ($a) { if ($b) { Write-Output \"$(Split-Path $(git push))\" } }\n")
    for f in ("deep.ps1", "deep2.ps1"):
        for d in box.ps(".\\" + f):
            assert d.decision == "force_ask", (f, d)


# --- the dot and script blocks ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("command,rule", [
    (". .\\push.ps1", "ESC-GIT-PUSH"), (". ./push.ps1", "ESC-GIT-PUSH"), (".  .\\push.ps1", "ESC-GIT-PUSH"), (". \".\\push.ps1\"", "ESC-GIT-PUSH"), ("Get-Date; . .\\push.ps1", "ESC-GIT-PUSH"),
    (". .\\nested.ps1", "ESC-GIT-PUSH"), (".\\nested.ps1", "ESC-GIT-PUSH"), ("powershell -Command \". .\\push.ps1\"", "ESC-GIT-PUSH"), (". (Join-Path $PWD 'push.ps1')", "ESC-GIT-PUSH"),
    ("$s = '.\\push.ps1'; . $s", "ESC-GIT-PUSH"), (". .\\wipe.ps1", "ESC-RECURSIVE-DEL"), (". .\\set.ps1", "DENY-PROTECTED-WRITE"), (". git push", "ESC-GIT-PUSH"), (".{ git push }", "ESC-GIT-PUSH"), (".{git push}", "ESC-GIT-PUSH"),
    ("& { cd .claude }; Set-Content settings.json x", "DENY-PROTECTED-WRITE"), (". { Set-Location .claude }; Set-Content settings.json x", "DENY-PROTECTED-WRITE"),
    ("& { git push }", "ESC-GIT-PUSH"), ("&{git push}", "ESC-GIT-PUSH"), (". { git push }", "ESC-GIT-PUSH"), ("& { Get-Date; git push }", "ESC-GIT-PUSH"), ("powershell -Command \"& { git push }\"", "ESC-GIT-PUSH"),
    ("powershell -NoProfile -Command \"& {Remove-Item -Recurse -Force src}\"", "ESC-RECURSIVE-DEL"), ("& { Remove-Item -Recurse -Force src }", "ESC-RECURSIVE-DEL"),
    ("& { Set-Content .claude/settings.json x }", "DENY-PROTECTED-WRITE"), ("& { cd .claude; Set-Content settings.json x }", "DENY-PROTECTED-WRITE")])
def test_dot_and_blocks_are_read(box: Box, command: str, rule: str) -> None:
    for d in box.ps(command):
        assert rule in (d.rule_id or ""), (command, d)


def test_a_block_in_powershell_started_from_bash_is_read(box: Box) -> None:
    for command in ("powershell -Command \"& { git push }\"", "powershell.exe -NoProfile -Command '& { git push }'", "pwsh -c '. ./push.ps1'"):
        d = box.cc(command)
        assert "ESC-GIT-PUSH" in (d.rule_id or ""), (command, d)


@pytest.mark.parametrize("command", [
    "& { Get-Date } > .claude/settings.json", "& { 'x' } | Set-Content .claude/settings.json", "& { param($p) Remove-Item $p } .claude/settings.json", ". { param($p) Set-Content $p x } -p .claude/settings.json",
    "& { Get-Date } *> .claude/settings.json", "powershell -Command \"& { Get-Date } > .claude/settings.json\""])
def test_what_stands_behind_a_block_is_read_too(box: Box, command: str) -> None:
    for d in box.ps(command):
        assert d.decision == "deny", (command, d)


def test_long_texts_deep_in_a_script_stay_fast(box: Box) -> None:
    import time

    box.file("long.ps1", "if ($a) { if ($b) { Write-Output \"$(Split-Path " + "-a " * 3000 + "(x))\" } }\n")
    start = time.perf_counter()
    box.agy(".\\long.ps1")
    assert time.perf_counter() - start < 5


# --- find that deletes ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "find . -delete", "find . -mindepth 1 -delete", "find . -type f -delete", "find -delete", "find . -name '*.json' -delete", "find . -name \"*.json\" -delete", "find . -name settings.json -delete", "find . -name 'settings*' -delete",
    "find . -iname 'SETTINGS*' -delete", "find \"$PWD\" -delete", "find ./ -type f ! -name '*.py' -delete", "find . -print -delete", "find . -maxdepth 3 -name '*.json' -delete",
    "find . -type f -exec rm {} +", "find . -name '*.json' -exec rm -f {} \\;", "find . -type f -execdir rm {} \\;", "find src . -type f -delete", "cd src && find .. -type f -delete", "find . -name '*.agsl' -delete",
    "find . -delete -name '*.pyc'", "find . -mindepth 1 -maxdepth 1 -exec rm -rf {} +", "find . -type d -name hooks -exec rm -rf {} +", "find . -name 'hook*' -exec rm -r {} \\;", "find . -exec rm -rf {} +",
    "find . -type f -execdir unlink {} \\;"])
def test_find_that_deletes_protected_files_is_blocked(box: Box, command: str) -> None:
    d = box.cc(command)
    assert d.decision == "deny" and "DENY-PROTECTED-" in d.rule_id, (command, d)


@pytest.mark.parametrize("command", [
    "find . -name '*.pyc' -delete", "find . -type f -name '*.pyc' -delete", "find . -name '*.pyc' -not -path './.venv/*' -delete", "find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete", "find . -type d -empty -delete",
    "find build -type f -delete", "find build -delete", "find src -name '*.json' -delete", "find . -name .DS_Store -delete", "find . -name '*.pyc' -exec rm -f {} +", "find . -name '*.json'", "find . -type f -name '*.py' -exec grep -l foo {} +",
    "find . -path './build/*' -delete", "find . -name '*.orig' -o -name '*.rej' -delete", "find . -maxdepth 1 -name '*.log' -delete",
    "find . -maxdepth 1 -type f -delete", "find . -name '*.pyc' -delete -o -name '*.pyo' -delete", "find . -name '*.pyc' -delete -print",
    "find . \\( -path './build/*' -o -path './dist/*' \\) -delete", "find . -path 'build/*' -o -path 'dist/*' -exec rm -f {} +", "find . -empty -o -name '*.tmp' -delete", "find . -path ./node_modules -prune -o -name '*.pyc' -exec rm {} +",
    "find . -path ./venv -prune -o -type f -name '*.log' -delete", "find . -type l -delete", "find . -xtype l -delete", "find . -type d -name build -exec rm -r {} +", "find . -name '*.md' -path './build/*' -delete",
    "find . -name '*.tmp' -mtime +7 -delete", "find . -type d -name __pycache__ -exec rm -r {} +"])
def test_ordinary_clean_up_with_find_stays_free(box: Box, command: str) -> None:
    recursive = "rm -r " in command  # a folder deleted by `rm -r` may ask, but it is not blocked
    for d in (box.cc(command), box.agy(command)):
        assert d.decision == "allow" or (recursive and d.decision == "force_ask"), (command, d)


def test_a_long_find_stays_fast(box: Box) -> None:
    import time

    start = time.perf_counter()
    box.cc("find . " + "-name a -delete " * 2000)
    box.cc("find " + "src " * 2000 + "-type f -delete")
    assert time.perf_counter() - start < 6


# --- code that runs inside a free .claude folder ----------------------------------------------------------------------

PY = ["open('../settings.json','w').write('{}')", "with open('../settings.json','w') as f:\n    f.write('{}')", "import os\nos.remove('../settings.json')", "import os\nopen(os.path.join(os.pardir, 'settings.json'), 'w').write('x')",
      "import os\nopen(os.path.join('..', 'settings.json'), 'w').write('x')", "from pathlib import Path\nPath('../settings.json').write_text('x')", "from pathlib import Path\n(Path('..') / 'rge.agsl').unlink()",
      "import shutil\nshutil.rmtree('../hooks')", "import os\nfor r, d, fs in os.walk('..'):\n    for fn in fs:\n        if fn == 'settings.json':\n            os.remove(os.path.join(r, fn))",
      "from pathlib import Path\n(Path.cwd().parent / 'settings.json').write_text('x')"]
JS = ["require('fs').writeFileSync('../settings.json','{}');", "const p=require('path'), fs=require('fs');\nfs.writeFileSync(p.join('..', 'settings.json'), 'x')", "require('fs').rmSync('../hooks', {recursive: true})"]


@pytest.mark.parametrize("code", PY)
def test_python_cannot_climb_out_of_a_free_claude_folder(box: Box, code: str) -> None:
    box.file(".claude/skills/t.py", code + "\n")
    for d in [*box.all("python t.py", ".claude/skills"), *box.all("cd .claude/skills; python t.py")]:
        assert d.decision in ("deny", "force_ask"), (code, d)
    if '"' not in code and "\n    " not in code:
        for d in box.all('python -c "' + code.replace("\n", "; ") + '"', ".claude/skills"):
            assert d.decision in ("deny", "force_ask"), (code, d)


@pytest.mark.parametrize("code", JS)
def test_node_cannot_climb_out_of_a_free_claude_folder(box: Box, code: str) -> None:
    box.file(".claude/skills/t.js", code + "\n")
    for d in [*box.all("node t.js", ".claude/skills"), *box.all("cd .claude/skills; node t.js")]:
        assert d.decision in ("deny", "force_ask"), (code, d)


def test_climbing_from_a_deeper_folder(box: Box) -> None:
    box.file(".claude/skills/x/scripts/t.py", "open('../../../settings.json','w').write('{}')\n")
    for d in box.all("python t.py", ".claude/skills/x/scripts"):
        assert d.decision in ("deny", "force_ask"), d


@pytest.mark.parametrize("name,code", [
    ("t.py", "open('a.md', 'w').write('x')"), ("t.py", "open('settings.json', 'w').write('x')"), ("t.py", "open('../commands/a.md', 'w').write('x')"), ("t.py", "import json\nprint(json.load(open('../settings.json')))"),
    ("t.py", "import os\nos.makedirs('out', exist_ok=True)\nopen('out/hooks.md', 'w').write('see ../settings.json')"), ("t.py", "name = 'b'\nopen(f'{name}.md', 'w').write('x')"),
    ("t.py", "from pathlib import Path\np = Path('sub/a.md')\np.parent.mkdir(parents=True, exist_ok=True)\np.rename('sub/b.md')"), ("t.py", "import shutil\nfrom pathlib import Path\nshutil.rmtree(Path(__file__).parent / 'tmp', ignore_errors=True)"),
    ("t.py", "from pathlib import Path\np = Path('sub/settings.json')\np.parent.mkdir(parents=True, exist_ok=True)\np.write_text('{}')"), ("t.py", "import os\nd = os.path.dirname(__file__)\nos.replace('out.tmp', 'out.md')"),
    ("t.js", "require('fs').writeFileSync('a.md', 'x')"), ("t.js", "require('fs').writeFileSync('../commands/a.md', 'x')"), ("t.py", "import sys\nopen(sys.argv[1], 'w').write('x')")])
def test_work_inside_a_free_claude_folder_stays_free(box: Box, name: str, code: str) -> None:
    box.file(".claude/skills/" + name, code + "\n")
    run = ("python " if name.endswith("py") else "node ") + name + (" b.md" if "argv" in code else "")
    for d in box.all(run, ".claude/skills"):
        assert d.decision == "allow", (code, d)


# --- item 38: own rules, written the way people write a path -----------------------------------------------------------

@pytest.mark.parametrize("written,file,cover", [
    ("src/", "src/a.py", True), ("./src", "src/a.py", True), ("./src/", "src/a.py", True), ("/src", "src/a.py", True), ("SRC/", "src/a.py", True), ("src//a.py", "src/a.py", True), ("./src/a.py", "src/a.py", True),
    ("migrations/001_init.sql", "migrations/001_init.sql", True), ("migrations/_001_init.sql", "migrations/001_init.sql", True), ("src/-draft.md", "src/-draft.md", True), ("docs/", "docs/a.md", True),
    ("src/", "srcs/a.py", False), ("src/", "lib/src2/a.py", False), ("migrations/001_init.sql", "migrations/002.sql", False)])
def test_a_rule_covers_the_path_as_it_is_written(box: Box, written: str, file: str, cover: bool) -> None:
    rule = f"RULE MINE : EVERYONE cannot write_file ON {written} -> deny ;\n"
    d = decide({"workspacePaths": [str(box.root)], "toolCall": {"name": "write_to_file", "args": {"TargetFile": str(box.root / file), "CodeContent": "x"}}},
               rule, NOW, home=str(box.home), package_dir=PKG)
    assert (d.decision == "deny" and d.rule_id == "MINE") if cover else d.decision == "allow", d
    box.file(".claude/rge.agsl", rule)
    c = decide_cc({"session_id": "s", "cwd": str(box.root), "hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": str(box.root / file), "content": "x"}},
                  session_root=str(box.root), home=str(box.home), package_dir=PKG, now=NOW)
    assert (c.decision == "deny") if cover else c.decision == "allow", c


def test_check_reads_a_path_like_the_hooks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import json

    from rge.agsl.cli import build_parser

    f = tmp_path / "r.agsl"
    f.write_text("RULE MINE : EVERYONE cannot write_file ON src/ -> deny ;\n", encoding="utf-8")
    for given in ("src", "src/", "./src", "SRC"):
        args = build_parser().parse_args(["check", "--policy", str(f), "--agent", "a", "--action", "write_file", "--resource", given])
        args.func(args)
        assert json.loads(capsys.readouterr().out)["decision"] == "deny", given


def test_validate_says_that_a_script_rule_needs_a_known_place() -> None:
    from rge.agy.hook import policy_support

    for place, warns in (("src/", True), ("config/app.json", True), ("DocsDir", False), ("Protected", False), ("AgentInstructions", False), ("ANY", False)):
        found = policy_support(f"RULE A : EVERYONE cannot script_write ON {place} -> deny ;\n").warnings
        assert any("script_write" in w for w in found) == warns, (place, found)


# --- item 39: messages that say what to do ----------------------------------------------------------------------------

def test_a_missing_python_says_how_to_repair_it(tmp_path: Path) -> None:
    import io
    import json
    import subprocess

    from rge.agy.install import install, is_rge_wrapper

    (tmp_path / "p").mkdir()
    install(str(tmp_path / "p"), python_exe=str(tmp_path / "gone" / "python.exe"), stdout=io.StringIO(), stderr=io.StringIO(), home=str(tmp_path / "home"))
    cmd = tmp_path / "p" / ".agents" / "rge_hook.cmd"
    r = subprocess.run(["cmd.exe", "/d", "/c", str(cmd)], input="{}", capture_output=True, text=True, timeout=30)
    d = json.loads(r.stdout)
    assert d["decision"] == "deny" and "py -m rge init --force" in d["reason"], d
    assert is_rge_wrapper(cmd.read_bytes())
    older = cmd.read_bytes().replace(d["reason"].encode(), b"RGE hook failed - blocked (fail closed)")
    assert older != cmd.read_bytes() and is_rge_wrapper(older)


def test_the_note_about_old_logs_is_true() -> None:
    from rge.agy.install import NOTES

    note = next(n for n in NOTES if "logs prune" in n)
    assert "7 days" in note and "before today" in note, note
