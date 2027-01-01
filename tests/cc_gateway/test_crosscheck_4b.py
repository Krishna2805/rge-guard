"""Batch 4 task 4b: the cross-check of review rounds 4 and 5 by both auditors (Hydrogen R5-A*, Astra A*), plus the
runner-wrapped shell bypass both called real (F10/M07). Each case names the finding it pins."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.hook import decide
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE
from rge.cc.hook import decide_cc

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
REPO = Path(__file__).resolve().parents[2]
PKG = str(REPO / "src" / "rge")
RI = "Remove-Item"


@pytest.fixture
def env(tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "proj"
    for d in (".claude", ".agents/skills/x", "tools", "docs", "src"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (root / ".agents" / "skills" / "x" / "SKILL.md").write_text("x", encoding="utf-8")
    (root / "CLAUDE.md").write_text("x", encoding="utf-8")
    (root / "README.md").write_text("x", encoding="utf-8")
    (root / "tools" / "CLAUDE.md").write_text("x", encoding="utf-8")
    (root / "tools" / "settings.json").write_text("{}", encoding="utf-8")
    (root / "tools" / "evil.ps1").write_text(f"{RI} .claude/settings.json\n", encoding="utf-8")
    (root / "tools" / "fix.sh").write_text("rm .claude/settings.json\n", encoding="utf-8")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    return {"root": root, "home": home}


def _cc(env: dict[str, Path], tool: str, command: str) -> Any:
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]), "tool_name": tool,
               "tool_input": {"command": command}}
    return decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW)


def _script(env: dict[str, Path], code: str, name: str = "s.py") -> Any:
    (env["root"] / "tools" / name).write_text(code, encoding="utf-8")
    return _cc(env, "Bash", f"python tools/{name}")


# --- shell standard input -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("tool,command", [
    ("PowerShell", "@'\nhi\n'@ | powershell -File tools/evil.ps1"),  # R5-A1 / A04
    ("PowerShell", f"'{RI} .claude/settings.json' | powershell -ExecutionPolicy Bypass"),  # R5-A2
    ("PowerShell", f"'{RI} .claude/settings.json' | powershell /NoLogo"),  # R5-A2
    ("Bash", "echo 'rm .claude/settings.json' | bash -s arg1"),  # R5-A2
    ("PowerShell", f"Write-Output -InputObject '{RI} .claude/settings.json' | powershell -Command -"),  # R5-A3
    ("Bash", "echo -n 'rm .claude/settings.json' | bash"),  # R5-A3
    ("Bash", "echo rm .claude/settings.json | bash"),  # R5-A3
    ("PowerShell", f"'Write-Output hello', '{RI} .claude/settings.json' | powershell -Command -"),  # A05
    ("Bash", "echo 'rm .claude/settings.json' | bash > out.txt"),  # A06
])
def test_text_sent_to_a_shell_is_read(env: dict[str, Path], tool: str, command: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-DEL"), (command, d)


def test_a_later_file_replaces_earlier_text(env: dict[str, Path]) -> None:
    d = _cc(env, "Bash", "echo hello | cat tools/fix.sh | bash")  # A07
    assert d.decision in ("force_ask", "deny") and d.decision != "allow", d
    assert d.rule_id == "ESC-SCRIPT-UNINSPECTED", d


def test_shell_with_a_script_does_not_run_its_input(env: dict[str, Path]) -> None:
    (env["root"] / "tools" / "ok.ps1").write_text("Write-Output fine\n", encoding="utf-8")
    d = _cc(env, "PowerShell", f"'{RI} .claude/settings.json' | powershell -ExecutionPolicy Bypass -File tools/ok.ps1")
    assert d.decision == "allow", d


# --- Python scripts: the write mode is read from the call (R5-A4, R5-A9, A01-A03, A15, A16, H16) ------------------------

def test_script_written_earlier_in_the_same_command(env: dict[str, Path]) -> None:
    d = _cc(env, "Bash", "cat > tools/w.py <<'EOF'\nopen('.claude/settings.json', 'w').write('x')\nEOF\npython tools/w.py")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("code,decision,rule", [
    ("open(\n '.claude/settings.json',\n 'w'\n).write('x')\n", "deny", "DENY-PROTECTED-WRITE"),  # R5-A4 / A02
    ("tag = 'a'; data = open('.claude/settings.json', mode).read()\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # R5-A9
    ("mode = 'r'\ndata = open('.claude/settings.json', mode).read()  # 'w' is forbidden\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # A15
    ("import os\nos.remove(path='.claude/settings.json')\n", "deny", "DENY-PROTECTED-DEL"),  # A16
    ("import os\nfd = os.open('.claude/settings.json',\n  os.O_WRONLY | os.O_CREAT)\n", "deny", "DENY-PROTECTED-WRITE"),
    ("import shutil\nshutil.copytree('src', '.agents/skills/y/../../hooks')\n", "deny", "DENY-PROTECTED-WRITE"),  # H16
    ("import shutil\nshutil.copytree('.agents/skills', 'backup')\n", "force_ask", "ESC-SCRIPT-INSTRUCTIONS"),  # H16
])
def test_sure_writes_from_the_parsed_call(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code)
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_protected_finding_is_kept_at_the_cap(env: dict[str, Path]) -> None:  # R5-A7
    code = "open('.claude/settings.json', 'w').write('x')\n" + "".join(
        f"open('docs/a{i}.md', 'w').write('x')\n" for i in range(210))
    d = _script(env, code, "many.py")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_exactly_the_cap_is_not_an_overflow(env: dict[str, Path]) -> None:  # A20
    from rge.agy.script_flow import MAX_FINDINGS

    code = "".join(f"open('docs/a{i}.md', 'w').write('x')\n" for i in range(MAX_FINDINGS))
    assert _script(env, code, "full.py").decision == "allow"
    code += "open('docs/last.md', 'w').write('x')\n"
    d = _script(env, code, "over.py")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-UNINSPECTED"), d


# --- inline code (R5-A5, R5-A6, A10, A17, A18) ------------------------------------------------------------------------

@pytest.mark.parametrize("command,decision,rule", [
    ("python -c \"import os; open(os.environ['R'] + '/CLAUDE.md', 'w').write('x')\"", "force_ask",
     "ESC-SCRIPT-INSTRUCTIONS"),
    ("python -c \"open('.agents/skills/x' + '/settings.json', 'w').write('x')\"", "deny", "DENY-PROTECTED-WRITE"),
    ("python -c \"open('.agents/skills/' + 'x/hooks.json', 'w').write('x')\"", "deny", "DENY-PROTECTED-WRITE"),
    ("python -c \"import os; open(os.path.join('.agents/skills/x', 'settings.json'), 'w')\"", "deny",
     "DENY-PROTECTED-WRITE"),
    ("python -c \"open('CLAUDE.md','w').write('settings.json')\"", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
])
def test_inline_code_forms(env: dict[str, Path], command: str, decision: str, rule: str) -> None:
    d = _cc(env, "Bash", command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_antigravity_inline_docs_path_behind_an_unknown_prefix(tmp_path: Path) -> None:  # R5-A5
    ws = str(tmp_path / "ws")
    payload = {"workspacePaths": [ws], "toolCall": {"name": "run_command", "args": {
        "CommandLine": "python -c \"import os; open(os.environ['R'] + '/docs/a.md', 'w').write('x')\"", "Cwd": ws}}}
    d = decide(payload, DEFAULT_POLICY_TEMPLATE, NOW, home="c:/users/tester", package_dir=PKG)
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-DOCS"), d


# --- PowerShell lists and pipelines (R5-A8, A08, A09, A14, A19, A22) ---------------------------------------------------

@pytest.mark.parametrize("command,decision,rule", [
    ("'.agents/skills/x/SKILL.md' | Rename-Item -Path $_ -NewName settings.json", "deny", "DENY-PROTECTED-WRITE"),
    ("Get-Item .claude/settings.json | Rename-Item -LiteralPath $_ -NewName bak.json", "deny", "DENY-PROTECTED-DEL"),
    ("'tools/settings.json' | Copy-Item -Path $_ -Destination .agents/skills/x/", "deny", "DENY-PROTECTED-WRITE"),
    ("Set-Content -Path @('.claude/settings.json','notes.txt') -Value x", "deny", "DENY-PROTECTED-WRITE"),
    (f"Get-Item CLAUDE.md,README.md | {RI}", "force_ask", "ESC-INSTRUCTIONS-DEL"),
])
def test_powershell_list_forms(env: dict[str, Path], command: str, decision: str, rule: str) -> None:
    d = _cc(env, "PowerShell", command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_foreach_list_longer_than_followed_asks(env: dict[str, Path]) -> None:  # A08, B24
    for i in range(17):
        (env["root"] / "src" / f"f{i}.txt").write_text("x", encoding="utf-8")
    files = ", ".join(f"src/f{i}.txt" for i in range(17)) + ","
    d = _cc(env, "PowerShell", f"foreach ($p in Get-Item {files} .claude/settings.json) {{ {RI} $p }}")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-DEL"), d  # protected items are followed first
    d = _cc(env, "PowerShell", f"foreach ($p in Get-Item {files} src/f0.txt) {{ {RI} $p }}")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-UNINSPECTED"), d


def test_long_listing_without_a_consumer_is_allowed(env: dict[str, Path]) -> None:  # A19, B22, B24
    for i in range(18):
        (env["root"] / "src" / f"f{i}.txt").write_text("x", encoding="utf-8")
    ps_files = ", ".join(f"src/f{i}.txt" for i in range(18))
    assert _cc(env, "PowerShell", f"Get-Item {ps_files}").decision == "allow"
    assert _cc(env, "PowerShell", f"Get-Item {ps_files} | Select-Object Name").decision == "allow"
    lits = ", ".join(f"'src/f{i}.txt'" for i in range(18))
    assert _cc(env, "PowerShell", f"{lits} | Select-Object Length").decision == "allow"
    assert _cc(env, "PowerShell", f"{lits} | ForEach-Object {{ Get-Content $_ }}").decision == "allow"
    assert _cc(env, "Bash", "ls " + " ".join(f"src/f{i}.txt" for i in range(18))).decision == "allow"


def test_nested_item_loops_share_one_budget(env: dict[str, Path]) -> None:  # A14 / M10
    def lst(p: str) -> str:
        return ", ".join(f"'docs/{p}{i}.md'" for i in range(17))
    cmd = f"{lst('a')} | ForEach-Object {{ {lst('b')} | ForEach-Object {{ {lst('c')} | ForEach-Object {{ " \
          f"{lst('d')} | ForEach-Object {{ Get-Content $_ }} }} }} }}"
    t0 = time.process_time()
    d = _cc(env, "PowerShell", cmd)
    assert time.process_time() - t0 < 10, "the item budget did not bound the work"
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-UNINSPECTED"), d


# --- copy destinations (R5-A11, A12, A13) -----------------------------------------------------------------------------

def test_copy_of_a_trailing_dot_instruction_name(env: dict[str, Path]) -> None:  # R5-A11
    d = _cc(env, "Bash", "cp tools/CLAUDE.md. docs/")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


def test_copy_into_a_folder_made_earlier(env: dict[str, Path]) -> None:  # A12
    d = _cc(env, "Bash", "mkdir -p .agents/skills/new && cp tools/settings.json .agents/skills/new")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_remote_drive_destination_is_not_probed(env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:  # A13
    import rge.agy.adapter as adapter_mod
    import rge.agy.paths as paths_mod

    monkeypatch.setattr(paths_mod, "_drive_is_remote", lambda d: d[:2].lower() == "z:")
    seen: list[str] = []
    real = adapter_mod.os.path.isdir
    monkeypatch.setattr(adapter_mod.os.path, "isdir", lambda p: seen.append(str(p)) or (
        False if str(p)[:2].lower() == "z:" else real(p)))
    _cc(env, "Bash", "cp tools/settings.json Z:/share/folder")
    assert not any(x[:2].lower() == "z:" for x in seen), seen


# --- runners (R5-A10 / A21, F10 / M07) ---------------------------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "uv run --python 3.11 rg FromBase64String src", "allow", None),
    ("Bash", "mytool.exe cat FromBase64String", "force_ask", "ESC-OPAQUE"),
    ("PowerShell", f"uv run powershell -Command \"{RI} .claude\"", "deny", "DENY-PROTECTED-DEL"),
    ("Bash", "uv run bash -c \"rm -rf .claude\"", "deny", "DENY-PROTECTED-DEL"),
    ("PowerShell", "uv run powershell -Command \"Copy-Item tools/settings.json .agents/skills/x/\"", "deny",
     "DENY-PROTECTED-WRITE"),
    ("PowerShell", "uv run powershell -Command \"Invoke-Expression $c\"", "force_ask", "ESC-OPAQUE"),
])
def test_runner_forms(env: dict[str, Path], tool: str, command: str, decision: str, rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


# --- Hydrogen F07 (debate): a climb from an instruction folder the reader cannot fold is a protected place ----------

@pytest.mark.parametrize("code,decision,rule", [
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\n(p.parent / 'settings.json').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\n(p.parent / 'rules' / 'x.md').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("import os\np = '.agents/skills'; p = p\nopen(os.path.join(os.path.dirname(p), 'settings.json'), 'w')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("from pathlib import Path\np = Path('.agents/skills')\n(p.parent / 'settings.json').write_text('x')\n",
     "deny", "DENY-PROTECTED-WRITE"),
])
def test_unfolded_climb_from_an_instruction_folder(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code, "climb.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


# --- Astra M03 (debate): an instruction file name reached through a link keeps its name ------------------------------

def test_claude_md_through_a_junction_out_of_the_project(env: dict[str, Path], tmp_path: Path) -> None:
    import subprocess

    outside = tmp_path / "outside"
    outside.mkdir()
    link = env["root"] / "ext"
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"junction not possible: {r.stdout} {r.stderr}")
    d = _cc(env, "Bash", "echo x > ext/CLAUDE.md")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d
    assert _cc(env, "Bash", "echo x > ext/notes.md").decision == "allow"



# --- 4b review round 2 (Hydrogen 4B-1..4B-9) --------------------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("PowerShell", "echo 'iex $c' | powershell -Command -", "force_ask", "ESC-OPAQUE"),  # 4B-1
    ("PowerShell", f"echo '{RI} .claude/settings.json; $x=1' | powershell -Command -", "deny", "DENY-PROTECTED-DEL"),
    ("Bash", "echo 'rm .claude/settings.json; echo $x' | bash", "deny", "DENY-PROTECTED-DEL"),  # 4B-1
    ("Bash", "printf 'rm %s\\n' '.claude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # 4B-2
    ("Bash", "printf 'rm .claude/%s\\n' 'settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # 4B-2
    ("PowerShell", "@'\nhi\n'@ | powershell -File:tools/evil.ps1", "deny", "DENY-PROTECTED-DEL"),  # 4B-3
])
def test_round2_stdin_forms(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("command,decision,rule", [
    ("'tools/a.txt', 'tools/settings.json' | ForEach-Object { Copy-Item $_ .agents/skills/x/ }", "deny",
     "DENY-PROTECTED-WRITE"),  # 4B-4
    ("Get-Item tools/a.txt, tools/settings.json | ForEach-Object { Copy-Item $_ .agents/skills/x/ }", "deny",
     "DENY-PROTECTED-WRITE"),  # 4B-4
    ("Set-Content -Path @('notes.txt', 'CLAUDE.md') -Value x", "force_ask", "ESC-INSTRUCTIONS-WRITE"),  # 4B-5
    ("Set-Content @('a.txt', 'b.txt', 'CLAUDE.md') x", "force_ask", "ESC-INSTRUCTIONS-WRITE"),  # 4B-5
    (f"{RI} @('notes.txt', '.claude/settings.json')", "deny", "DENY-PROTECTED-DEL"),
])
def test_round2_powershell_forms(env: dict[str, Path], command: str, decision: str, rule: str) -> None:
    (env["root"] / "tools" / "a.txt").write_text("x", encoding="utf-8")
    d = _cc(env, "PowerShell", command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\n(p / '..' / 'settings.json').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # 4B-6
    ("from pathlib import Path\np = Path('.agents/skills/x'); p = p\n(p.parent / '..' / 'settings.json').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # 4B-6
    ("import os\nos.open(path='.claude/settings.json', flags=os.O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),  # 4B-8
    ("import shutil\nshutil.rmtree(path='.claude')\n", "deny", "DENY-PROTECTED-DEL"),  # 4B-8
    ("import os\nos.rmdir('.claude')\n", "deny", "DENY-PROTECTED-DEL"),  # 4B-8
    ("import os\nos.rename(src='.claude/settings.json', dst='bak.json')\n", "deny", "DENY-PROTECTED-WRITE"),
])
def test_round2_script_forms(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code, "r2.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


@pytest.mark.parametrize("command", [
    "python -c \"from pathlib import Path; Path('.agents/skills/x').joinpath('settings.json').write_text('x')\"",
    "python -c \"from pathlib import Path; Path('.agents/skills/x/a.md').with_name('settings.json').write_text('x')\"",
])
def test_round2_inline_join_calls(env: dict[str, Path], command: str) -> None:  # 4B-7
    d = _cc(env, "Bash", command)
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), (command, d)


def test_claude_md_through_a_junction_under_docs(env: dict[str, Path], tmp_path: Path) -> None:  # 4B-9
    import subprocess

    outside = tmp_path / "outside2"
    outside.mkdir()
    link = env["root"] / "docs" / "sub"
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"junction not possible: {r.stdout} {r.stderr}")
    d = _cc(env, "Bash", "echo x > docs/sub/CLAUDE.md")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d



# --- 4b review round 2 (Astra B01-B25) --------------------------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "uv run bash -c 'echo ok' > .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),  # B01
    ("Bash", "bash -c 'echo ok' > .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),  # B01
    ("PowerShell", "Get-Item .claude/settings.json | ForEach-Object { Rename-Item -LiteralPath $_ -NewName bak.json }",
     "deny", "DENY-PROTECTED-DEL"),  # B03
    ("PowerShell", "Get-Item tools/settings.json | ForEach-Object { Copy-Item -LiteralPath $_ -Destination "
     ".agents/skills/x/ }", "deny", "DENY-PROTECTED-WRITE"),  # B04
    ("PowerShell", "Get-Item README.md, tools/settings.json | ForEach-Object { Copy-Item -LiteralPath $_ -Destination "
     ".agents/skills/x/ }", "deny", "DENY-PROTECTED-WRITE"),  # B04
    ("Bash", "echo 'echo \"$HOME\" > .claude/settings.json' | bash", "deny", "DENY-PROTECTED-WRITE"),  # B05
    ("Bash", "printf 'echo %s > .claude/settings.json\\n' ok | bash", "deny", "DENY-PROTECTED-WRITE"),  # B06
    ("Bash", "echo \"$CMD\" | bash", "force_ask", "ESC-SCRIPT-UNINSPECTED"),  # B06: text not followed asks
    ("PowerShell", "'Set-Content .claude/settings.json x' | powershell -File -", "deny", "DENY-PROTECTED-WRITE"),  # B07
    ("PowerShell", "Set-Content -Path @('.claude/settings.json', 'notes.txt') -Value x", "deny",
     "DENY-PROTECTED-WRITE"),  # B02
    ("Bash", "mkdir -p .agents/skills/new/sub && cp tools/settings.json .agents/skills/new", "deny",
     "DENY-PROTECTED-WRITE"),  # B13
    ("Bash", "cat tools/fix.sh | cat | bash", "force_ask", "ESC-SCRIPT-UNINSPECTED"),  # B21
])
def test_round2_astra_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("import os\nos.open(path='.claude/settings.json', flags=os.O_RDONLY)\n", "allow", None),  # C24
    ("import shutil\nshutil.move(src='.claude/settings.json', dst='bak.json')\n", "deny", "DENY-PROTECTED-WRITE"),  # B09
    ("import os\nos.remove('.claude/settings.json')\nmode = input()\n" + "".join(
        f"open('.claude/o{i}.json', mode)\n" for i in range(200)), "deny", "DENY-PROTECTED-DEL"),  # B10
    ("p = '.claude/settings.json'\nopen(p, 'w')\np = '/outside/.claude/hooks/other.json'\n", "deny",
     "DENY-PROTECTED-WRITE"),  # B11
    ("import shutil\nshutil.copytree('tools', '.agents/skills/..', dirs_exist_ok=True)\n", "deny",
     "DENY-PROTECTED-WRITE"),  # B12
    ("import os\nwriting = input()\nos.open('.claude/settings.json', os.O_WRONLY if writing else os.O_RDONLY)\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # B18
    ("import io\nmode = 'r'\nio.FileIO('.claude/settings.json', mode).read()\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # B19
    ("import io\nio.FileIO('.claude/settings.json', 'w').close()\n", "deny", "DENY-PROTECTED-WRITE"),  # B19
])
def test_round2_astra_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "b.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


@pytest.mark.parametrize("command,decision,rule", [
    ("python -c \"open('.agents/skills/' + 'my skill/settings.json', 'w')\"", "deny", "DENY-PROTECTED-WRITE"),  # B15
    ("python -c \"open('CLAUDE.md','w').write('src/settings.json')\"", "force_ask", "ESC-INSTRUCTIONS-WRITE"),  # B20
])
def test_round2_astra_inline(env: dict[str, Path], command: str, decision: str, rule: str) -> None:
    (env["root"] / ".agents" / "skills" / "my skill").mkdir()
    d = _cc(env, "Bash", command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_node_content_with_a_config_name_is_not_a_path(env: dict[str, Path]) -> None:  # B20
    d = _cc(env, "Bash", "node -e \"require('fs').writeFileSync('CLAUDE.md','settings.json')\"")
    assert d.decision == "force_ask", d


def test_docs_link_keeps_both_classes(env: dict[str, Path], tmp_path: Path) -> None:  # B16
    import os as _os

    (env["root"] / "docs" / "guide.md").write_text("x", encoding="utf-8")
    link = env["root"] / "src" / "CLAUDE.md"
    try:
        _os.symlink(env["root"] / "docs" / "guide.md", link)
    except OSError as exc:
        pytest.skip(f"symlink not allowed: {exc}")
    policy = "RULE D : EVERYONE cannot write_file ON DocsDir -> deny ;\n" \
             "RULE I : EVERYONE can write_file ON AgentInstructions -> escalate ;\n"
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]), "tool_name": "Write",
               "tool_input": {"file_path": str(link), "content": "x"}}
    d = decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW,
                  policy_text=policy)
    assert (d.decision, d.rule_id) == ("deny", "D"), d
    d = decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW,
                  policy_text="RULE I : EVERYONE can write_file ON AgentInstructions -> escalate ;\n")
    assert (d.decision, d.rule_id) == ("force_ask", "I"), d  # C26: the instruction class is there too


def test_nested_docs_name_does_not_hide_a_linked_instruction(env: dict[str, Path], tmp_path: Path) -> None:  # B17
    import subprocess

    outside = tmp_path / "outside3"
    outside.mkdir()
    (env["root"] / "src" / "docs").mkdir()
    link = env["root"] / "src" / "docs" / "ext"
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"junction not possible: {r.stdout} {r.stderr}")
    d = _cc(env, "Bash", "echo x > src/docs/ext/CLAUDE.md")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


def test_evidence_search_does_not_spend_the_command_budget(env: dict[str, Path]) -> None:  # B14
    lst = ", ".join(f"'docs/a{i}.md'" for i in range(17))
    (env["root"] / "tools" / "a.ps1").write_text(
        f"{lst} | ForEach-Object {{ Set-Content -Path $_ -Value x }}\n" + "# c\n" * 127, encoding="utf-8")
    d = _cc(env, "PowerShell", "powershell -File tools/a.ps1; Get-Item README.md,.claude/settings.json | "
                               "ForEach-Object { Set-Content -Path $_ -Value x }")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_directory_change_on_a_remote_drive_is_not_probed(env: dict[str, Path],
                                                          monkeypatch: pytest.MonkeyPatch) -> None:  # B23
    import rge.agy.adapter as adapter_mod
    import rge.agy.paths as paths_mod

    monkeypatch.setattr(paths_mod, "_drive_is_remote", lambda d: d[:2].lower() == "z:")
    seen: list[str] = []
    real = adapter_mod.os.path.isdir
    monkeypatch.setattr(adapter_mod.os.path, "isdir", lambda p: seen.append(str(p)) or (
        False if str(p)[:2].lower() == "z:" else real(p)))
    _cc(env, "PowerShell", "Set-Location Z:\\work && Get-ChildItem")
    assert not any(x[:2].lower() == "z:" for x in seen), seen



# --- 4b review round 3 (Hydrogen R2-1..R2-8 on the round-2 code) ------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("PowerShell", f"{RI} (Get-Item .claude/settings.json)", "deny", "DENY-PROTECTED-DEL"),  # R2-1
    ("PowerShell", "Set-Content (Get-Item .claude/settings.json) x", "deny", "DENY-PROTECTED-WRITE"),  # R2-1
    ("PowerShell", f"powershell -Command \"{RI} .claude\" > out.txt", "deny", "DENY-PROTECTED-DEL"),  # R2-2
    ("PowerShell", "powershell -Command \"Invoke-Expression $c\" > out.txt", "force_ask", "ESC-OPAQUE"),  # R2-2
    ("PowerShell", "powershell -Command \"git push\" > out.txt", "force_ask", "ESC-GIT-PUSH"),  # R2-2
    ("PowerShell", "powershell -Command \"Write-Output x\" > .claude/settings.json", "deny",
     "DENY-PROTECTED-WRITE"),  # R2-2: the outer redirect still writes
    ("Bash", "printf '%s\\n' " + " ".join(f"a{i}" for i in range(16)) + " 'rm .claude/settings.json' | bash", "deny",
     "DENY-PROTECTED-DEL"),  # R2-3
    ("Bash", "printf '\\x72m\\x20\\x2eclaude/settings.json\\n' | bash", "deny", "DENY-PROTECTED-DEL"),  # R2-3
    ("PowerShell", "Set-Content -Path @('a(1).txt', 'CLAUDE.md') -Value x", "force_ask", "ESC-INSTRUCTIONS-WRITE"),
    ("PowerShell", f"{RI} @('a(1).txt', 'CLAUDE.md')", "force_ask", "ESC-INSTRUCTIONS-DEL"),  # R2-4
])
def test_round3_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_round3_home_settings_in_an_array(env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERPROFILE", str(env["home"]))  # R2-8
    d = _cc(env, "PowerShell", "Set-Content -Path @('notes.txt', \"$env:USERPROFILE/.claude/settings.json\") -Value x")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("command", [
    "python -c \"from pathlib import Path; Path('.agents/skills/x').joinpath('a', 'settings.json').write_text('x')\"",
    "node -e \"const p = require('path'); require('fs').writeFileSync(p.resolve('.agents/skills/x', 'settings.json'), "
    "'x')\"",
])
def test_round3_inline_join_arguments(env: dict[str, Path], command: str) -> None:  # R2-5
    d = _cc(env, "Bash", command)
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\n(p / '../settings.json').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # R2-6
    ("import os\np = '.agents/skills'; p = p\nopen(os.path.join(p, '..', 'settings.json'), 'w')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # R2-6
    ("p = '.agents/skills'; p = p\nopen(f\"{p}/../settings.json\", 'w')\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\nq = p.parent\n(q / 'rules' / 'x.md').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # R2-7
])
def test_round3_script_climbs(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code, "r3.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)



# --- 4b review round 3 (Astra C01-C27 on the round-2 code) ------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "printf '%s\\n' " + " ".join(f"a{i}" for i in range(15)) + " 'echo ok' 'rm .claude/settings.json' | bash",
     "deny", "DENY-PROTECTED-DEL"),  # C01
    ("Bash", "printf '%s%s\\n' 'rm ' '.claude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # C02
    ("Bash", "printf 'echo ok > %.7s/settings.json\\n' '.claudeX' | bash", "force_ask", "ESC-SCRIPT-UNINSPECTED"),  # C03
    ("Bash", "echo -e 'echo ok\\nrm .claude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # C04
    ("Bash", "echo \"open('.claude/settings.json','w').write('x')\" | python -", "deny", "DENY-PROTECTED-WRITE"),  # C05
    ("PowerShell", "powershell -Command \"cd .claude; Set-Content settings.json x\" > out.txt", "deny",
     "DENY-PROTECTED-WRITE"),  # C07
    ("Bash", "uv --directory .claude run bash -c 'echo x > settings.json'", "deny", "DENY-PROTECTED-WRITE"),  # C08
    ("PowerShell", f"Get-Item -LiteralPath @('.claude/settings.json', 'README.md') | {RI}", "deny",
     "DENY-PROTECTED-DEL"),  # C09
    ("PowerShell", "Set-Content -Path @('.claude/settings.json', 'notes (1).txt') -Value x", "deny",
     "DENY-PROTECTED-WRITE"),  # C10
    ("PowerShell", "Move-Item -Path @('.claude/settings.json', 'README.md') -Destination src/", "deny",
     "DENY-PROTECTED-DEL"),  # C11
    ("PowerShell", "Get-Item .claude/settings.json | ForEach-Object { if ($true) { Set-Content -LiteralPath $_ -Value x } }",
     "deny", "DENY-PROTECTED-WRITE"),  # C12
    ("PowerShell", "Get-Item .agents/skills/x | ForEach-Object { Copy-Item tools/settings.json -Destination $_.FullName }",
     "deny", "DENY-PROTECTED-WRITE"),  # C13
    ("Bash", "printf '%s\\n' 'echo ok\\nrm .claude/settings.json' | bash", "allow", None),  # C23: %s keeps backslashes
    ("Bash", "echo | bash", "allow", None),  # C25
    ("Bash", "echo -n | bash", "allow", None),  # C25
])
def test_round3_astra_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_round3_nested_stdin_shell_beyond_the_depth_asks(env: dict[str, Path]) -> None:  # C06
    (env["root"] / "tools" / "a.sh").write_text("bash -c \"echo 'rm .claude/settings.json' | bash\"\n", encoding="utf-8")
    d = _cc(env, "Bash", "bash tools/a.sh")
    assert d.decision in ("deny", "force_ask") and d.rule_id in ("DENY-PROTECTED-DEL", "ESC-SCRIPT-UNINSPECTED"), d


@pytest.mark.parametrize("code,decision,rule", [
    ("open('.claude/settings.json','w')\n" + "".join(f"open('/outside/.claude/o{i}.json','w')\n" for i in range(200)),
     "deny", "DENY-PROTECTED-WRITE"),  # C16
    ("import os\nos.open('.claude/settings.json', os.O_WRONLY | 0)\n", "deny", "DENY-PROTECTED-WRITE"),  # C17
    ("import os\ncreate = input()\nos.open('.claude/settings.json', os.O_WRONLY | (os.O_CREAT if create else 0))\n",
     "deny", "DENY-PROTECTED-WRITE"),  # C17
    ("import os\nfrom os import O_WRONLY as O_RDONLY\nos.open('.claude/settings.json', O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # C18 (round 6: a renamed alias proves nothing; allow at 7b0830e)
    ("import codecs\ncodecs.open(filename='.claude/settings.json', mode='w')\n", "deny", "DENY-PROTECTED-WRITE"),  # C19
])
def test_round3_astra_scripts(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code, "c.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_round3_reading_a_config_file_into_an_instruction_file(env: dict[str, Path]) -> None:  # C22
    d = _cc(env, "Bash", "python -c \"open('CLAUDE.md','w').write(open('tools/settings.json').read())\"")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


def test_round3_linked_instruction_keeps_the_external_class(env: dict[str, Path], tmp_path: Path) -> None:  # C20
    import subprocess

    outside = tmp_path / "outside4"
    outside.mkdir()
    link = env["root"] / "ext"
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"junction not possible: {r.stdout} {r.stderr}")
    policy = "RULE E : EVERYONE cannot write_file ON External -> deny ;\n" \
             "RULE I : EVERYONE can write_file ON AgentInstructions -> escalate ;\n"
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(env["root"]), "tool_name": "Write",
               "tool_input": {"file_path": str(link / "CLAUDE.md"), "content": "x"}}
    d = decide_cc(payload, session_root=str(env["root"]), home=str(env["home"]), package_dir=PKG, now=NOW,
                  policy_text=policy)
    assert (d.decision, d.rule_id) == ("deny", "E"), d


def test_round3_protected_item_first_in_block_runs(env: dict[str, Path]) -> None:  # C27
    d = _cc(env, "PowerShell", "Get-Item README.md,.claude/settings.json | ForEach-Object { Set-Content $_ x }")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d



# --- 4b final cross-check (Astra D01-D10 regressions against 7b0830e, D17-D19 new false verdicts) ---------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "echo ok | python - < tools/w.py", "deny", "DENY-PROTECTED-WRITE"),  # D02
    ("PowerShell", f"{RI} (Get-Item .claude/settings.json).FullName", "deny", "DENY-PROTECTED-DEL"),  # D03
    ("PowerShell", "Get-Item README.md | ForEach-Object { Set-Content -Path @($_.FullName, '.claude/settings.json') "
     "-Value x }", "deny", "DENY-PROTECTED-WRITE"),  # D04
    ("Bash", "uv run powershell > .claude/settings.json -Command \"Write-Output ok\"", "deny",
     "DENY-PROTECTED-WRITE"),  # D05
    ("Bash", "python -c \"from pathlib import Path; (Path('.agents/skills/x') / ('settings.json')).write_text('x')\"",
     "deny", "DENY-PROTECTED-WRITE"),  # D09
    ("Bash", "echo x > .claude/settings.json; printf 'C:\\XML\\n' | cat", "deny", "DENY-PROTECTED-WRITE"),  # D10
    ("PowerShell", "Get-Item .agents/skills/x/SKILL.md | ForEach-Object { Copy-Item tools/settings.json -Destination "
     "$_.FullName }", "force_ask", "ESC-INSTRUCTIONS-WRITE"),  # D17
    ("Bash", "printf 'echo 100%%\\n' | bash", "allow", None),  # D19
])
def test_final_regressions_commands(env: dict[str, Path], tool: str, command: str, decision: str,
                                    rule: str | None) -> None:
    (env["root"] / "tools" / "w.py").write_text("open('.claude/settings.json','w')\n", encoding="utf-8")
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("script,decision,rule", [
    ("bash -c 'echo ok | bash > .claude/settings.json'\n", "deny", "DENY-PROTECTED-WRITE"),  # D06
    ("bash -c 'echo ok | bash tools/read.sh'\n", "allow", None),  # D18
])
def test_final_regressions_nested_shells(env: dict[str, Path], script: str, decision: str, rule: str | None) -> None:
    (env["root"] / "tools" / "read.sh").write_text("echo hi\n", encoding="utf-8")
    (env["root"] / "tools" / "a.sh").write_text(script, encoding="utf-8")
    d = _cc(env, "Bash", "bash tools/a.sh")
    assert (d.decision, d.rule_id) == (decision, rule), (script, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("import os\np = '.claude'\np = p\nopen(os.path.join(p, 'skills', '..', 'settings.json'), 'w')\n",
     "deny", "DENY-PROTECTED-WRITE"),  # D01 (at least ask; 7b0830e denied)
    ("import os\nfrom os import O_RDONLY as flags\nflags = os.O_WRONLY | os.O_TRUNC\nos.open('.claude/settings.json', flags)\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # D07
    ("import shutil\nfrom pathlib import Path\nshutil.move('tools/hooks.json', '.agents/skills/..')\nif True:\n"
     "    p = Path('.agents/skills')\n    p = p\n    q = p.parent\n", "deny", "DENY-PROTECTED-WRITE"),  # D08
])
def test_final_regressions_scripts(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    (env["root"] / "tools" / "hooks.json").write_text("{}", encoding="utf-8")
    d = _script(env, code, "d.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)



# --- 4b round 4: Hydrogen final H1/H3/H4/H6 and pre-existing gaps (D12, D13, D15, D20, poetry -C) ---------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("PowerShell", f"{RI} ('a.txt', (Get-Item '.claude/settings.json'))", "deny", "DENY-PROTECTED-DEL"),  # H1
    ("PowerShell", "Set-Content ('a.txt', (Get-Item '.claude/settings.json')) x", "deny", "DENY-PROTECTED-WRITE"),  # H1
    ("Bash", "printf -- 'rm .claude/settings.json\\n' | bash", "deny", "DENY-PROTECTED-DEL"),  # H4
    ("Bash", "printf 'rm \\u002eclaude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # H4
    ("Bash", "echo \"$code\" | python -", "force_ask", "ESC-SCRIPT-UNINSPECTED"),  # H6 / D14
    ("Bash", "poetry -C .claude run bash -c 'echo x > settings.json'", "deny", "DENY-PROTECTED-WRITE"),  # H5
    ("PowerShell", f"foreach ($p in Get-Item -LiteralPath @('.claude/settings.json', 'README.md')) {{ {RI} $p }}",
     "deny", "DENY-PROTECTED-DEL"),  # D12
    ("PowerShell", f"{RI} (Get-Item -LiteralPath @('.claude/settings.json', 'README.md'))", "deny",
     "DENY-PROTECTED-DEL"),  # D13
    ("Bash", "echo -e -n 'echo ok\\nrm .claude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # D15
])
def test_round4_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\nopen(p.joinpath('..', 'settings.json'), 'w')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # H3
    ("p = '.agents/skills'; p = p\nopen(p + '/../settings.json', 'w')\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # H3
    ("from pathlib import Path\np = Path('.agents/skills'); p = p\np.with_name('settings.json').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # H3
    ("import codecs\ncodecs.open(filename='.claude/settings.json', mode='r')\n", "allow", None),  # D20
])
def test_round4_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r4.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)



# --- 4b round 5 (Hydrogen's review of round 4) ------------------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "printf '\\U12345678\\n' | cat", "allow", None),  # R4-1: never a crash
    ("Bash", "echo -e '\\U99999999' | cat", "allow", None),  # R4-1
    # R4-3: one to four (or eight) hex digits, read greedily as bash does (`\\u2ec` is U+02EC, so Hydrogen's
    # `\\u2eclaude` example decodes to `\u02eclaude`, not `.claude`); `\\u63` followed by `l` is `c`
    ("Bash", "printf 'rm .\\u63laude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # R4-3
    ("Bash", "echo -e 'rm .\\U63laude/settings.json' | bash", "deny", "DENY-PROTECTED-DEL"),  # R4-3
    ("Bash", "printf 'rm \\u2eclaude/settings.json' | bash", "allow", None),  # greedy: not a protected path
    ("PowerShell", "Set-Content -Path @( '.claude/settings.json' ) x", "deny", "DENY-PROTECTED-WRITE"),  # R4-6
])
def test_round5_hydrogen_commands(env: dict[str, Path], tool: str, command: str, decision: str,
                                  rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("open('.agents/skills/./../settings.json', 'w').write('x')\n", "deny", "DENY-PROTECTED-WRITE"),  # R4-2
    ("from pathlib import Path\np = Path('.agents/skills/sub'); p = p\nopen(p.joinpath('..', '..', 'settings.json'), 'w')\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # R4-5
])
def test_round5_hydrogen_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r5.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)



# --- 4b round 5 (Astra E01-E12 on the round-4 code) ------------------------------------------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "uv run powershell -Command Write-Output ok > .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),  # E01
    ("PowerShell", "Set-Content -Path @('$_x', '.claude/settings.json') -Value x", "deny", "DENY-PROTECTED-WRITE"),  # E02
    ("Bash", "python -c \"open('%s/%s' % ('.agents/skills/x', 'settings.json'), 'w')\"", "deny",
     "DENY-PROTECTED-WRITE"),  # E05
    ("Bash", "python -c \"open('{}/{}'.format('.agents/skills/x', 'settings.json'), 'w')\"", "deny",
     "DENY-PROTECTED-WRITE"),  # E05
    ("Bash", "echo \"echo $HOME > .claude/settings.json\" | bash", "deny", "DENY-PROTECTED-WRITE"),  # E08
    ("Bash", "echo \"echo $HOME > notes.txt\" | bash", "force_ask", "ESC-SCRIPT-UNINSPECTED"),  # E08: still asks
])
def test_round5_astra_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


def test_round5_nested_wrapper_keeps_outer_redirect(env: dict[str, Path]) -> None:  # E07
    (env["root"] / "tools" / "a.sh").write_text("bash -c \"uv run bash -c 'echo ok' > .claude/settings.json\"\n",
                                                encoding="utf-8")
    d = _cc(env, "Bash", "bash tools/a.sh")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


@pytest.mark.parametrize("code,decision,rule", [
    ("from pathlib import Path\nq = Path('.agents/skills'); q = q\np = '.claude/settings.json'\nif input():\n"
     "    p = q.parent\nopen(p, 'w')\n", "deny", "DENY-PROTECTED-WRITE"),  # E04 (F08: the sink writes p)
    ("from pathlib import Path\nq = Path('.agents/skills'); q = q\np = q.parent\nif input():\n"
     "    p = '.claude/settings.json'\nopen(p, 'w')\n", "deny", "DENY-PROTECTED-WRITE"),  # E04, other order
    ("import os\nfrom os import O_RDONLY\nO_RDONLY = os.O_WRONLY\nos.open(path='.claude/settings.json', flags=O_RDONLY)\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # E09 keyword form
    ("import os\nfrom os import O_WRONLY as fl\nfl = os.O_RDONLY\nos.open('.claude/settings.json', fl)\n",
     "force_ask", "ESC-SCRIPT-PROTECTED"),  # E11
    ("from pathlib import Path\np = Path('CLAUDE.md'); p = p\np.with_name('A' + 'GENTS.md').write_text('x')\n",
     "force_ask", "ESC-SCRIPT-INSTRUCTIONS"),  # E10: the instruction seed is kept
])
def test_round5_astra_scripts(env: dict[str, Path], code: str, decision: str, rule: str) -> None:
    d = _script(env, code, "e.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_round5_nested_groups_are_bounded(env: dict[str, Path]) -> None:  # E12
    expr = "README.md"
    for _ in range(14):
        expr = f"(Get-Item {expr})"
    t0 = time.process_time()
    d = _cc(env, "PowerShell", f"Get-Content {expr}")
    d2 = _cc(env, "PowerShell", f"Get-Item {expr}")  # round 6 (Astra F09): the lister path reads the groups
    assert time.process_time() - t0 < 5, "nested groups were not bounded"
    assert d.decision == "allow" and d2.decision == "allow", (d, d2)



# --- 4b round 6 (option A: the round-5 review regressions; Astra F01-F10, Hydrogen "$_") -------------------------------

@pytest.mark.parametrize("tool,command,decision,rule", [
    ("PowerShell", "Get-Item .claude/settings.json | Set-Content -Path \"$_\",'README.md' -Value x", "deny",
     "DENY-PROTECTED-WRITE"),  # Hydrogen: "$_" expands
    ("PowerShell", "Get-Item .claude/settings.json | Set-Content -Path @(\"$_\", 'README.md') -Value x", "deny",
     "DENY-PROTECTED-WRITE"),
    ("PowerShell", "Get-Item .claude/settings.json | Set-Content -Path '$_x' -Value x", "allow", None),  # F07
    ("Bash", "uv --directory src run powershell -Command Write-Output ok > .claude/settings.json", "deny",
     "DENY-PROTECTED-WRITE"),  # F10: the outer redirect, against the outer folder
    ("Bash", "uv --directory .claude run powershell -Command Write-Output ok > notes.txt", "allow", None),  # F04
])
def test_round6_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


@pytest.mark.parametrize("code,decision,rule", [
    ("import os\nfrom os import O_WRONLY\nos.open('.claude/settings.json', O_WRONLY)\ndef g():\n    O_WRONLY = 1\n",
     "deny", "DENY-PROTECTED-WRITE"),  # F01 (deny at 7b0830e)
    ("import os\ndef f(O_RDONLY):\n    os.open(path='.claude/settings.json', flags=O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # F03 (ask at 7b0830e)
    ("import os\nfrom os import O_RDONLY\nos.open('.claude/settings.json', O_RDONLY)\ndef g():\n    O_RDONLY = 1\n",
     "allow", None),  # F05 (allow at 7b0830e)
    ("from pathlib import Path\ndef f(c):\n    q = Path('.agents/skills'); q = q\n    if c:\n        return q.parent\n"
     "    return '.claude/settings.json'\nopen(f(input()), 'w')\n", "deny", "DENY-PROTECTED-WRITE"),  # F02
    ("from pathlib import Path\ndef f(c):\n    q = Path('.agents/skills'); q = q\n    if c:\n"
     "        return '.claude/settings.json'\n    return q.parent\nopen(f(input()), 'w')\n", "deny",
     "DENY-PROTECTED-WRITE"),  # F02, other order
])
def test_round6_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r6.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


# --- 4b round 7 (Astra G01-G05; auditors cross-checked each other's points) ------------------------------------------

_GI = "Get-Item .claude/settings.json | ForEach-Object { "


@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "uv --directory .claude run powershell -Command Write-Output 'a^<b' > notes.txt", "allow", None),  # G02
    ("Bash", "uv --directory .claude run powershell -Command Write-Output a^<b > notes.txt", "allow", None),
    ("Bash", "uv --directory .claude run powershell -Command Write-Output \"a^>b\" > notes.txt", "allow", None),
    ("Bash", "uv --directory .claude run cmd /c echo \"a^>b\" > notes.txt", "allow", None),  # caret in cmd quotes
    ("PowerShell", _GI + "Copy-Item README.md -Destination '$_x' }", "allow", None),  # G03
    ("PowerShell", _GI + "Move-Item README.md -Destination '$_x' }", "allow", None),
    ("PowerShell", _GI + "Remove-Item -Path '$_x' }", "allow", None),  # deny at 7b0830e: a literal name
    ("PowerShell", _GI + "Copy-Item README.md -Destination \"$_\" }", "deny", "DENY-PROTECTED-WRITE"),  # expands
    ("PowerShell", _GI + "Copy-Item README.md -Destination $_ }", "deny", "DENY-PROTECTED-WRITE"),
])
def test_round7_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)


_S = "'.claude/settings.json'"


@pytest.mark.parametrize("code,decision,rule", [
    (f"import os\ndef f(options):\n    os.open(path={_S}, flags=options.O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # G01 (ask at 7b0830e)
    (f"import os\ndef f(options):\n    os.open({_S}, options.O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # allow at 7b0830e: any receiver was proof
    (f"import os\ndef f(options):\n    os.open(path={_S}, flags=options.O_WRONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # ask at 7b0830e, deny in round 6
    (f"import os\ndef f(options):\n    os.open({_S}, options.O_WRONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # deny at 7b0830e: no proof of a write (Astra G01, write side)
    (f"import os as o\no.open(path={_S}, flags=o.O_RDONLY)\n", "allow", None),  # a real os alias
    (f"import os as o\no.open({_S}, o.O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),
    (f"import os\nos.open({_S}, os.O_RDONLY)\n", "allow", None),
    (f"from os import O_WRONLY\nimport os\nos.open({_S}, O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),
])
def test_round7_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r7.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_round7_rebound_flag_name_is_not_proof_of_a_read(env: dict[str, Path]) -> None:
    # R4-4 (Astra G04): allow at 7b0830e; round 8 resolves flag names through the scoped bindings
    code = ("import os\nfrom os import O_RDONLY\nO_RDONLY = os.O_WRONLY | os.O_TRUNC\n"
            "os.open('.claude/settings.json', O_RDONLY)\n")
    d = _script(env, code, "r7b.py")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-PROTECTED"), d


def test_round7_climbed_and_plain_values_keep_separate_signatures() -> None:  # G05: F02 at the signature level
    from rge.agy.script_flow import _Climbed, _value_sig

    def cls(_z: str) -> str:
        return "Protected"

    plain, climbed = ".claude/settings.json", _Climbed(".agents/skills/..")
    assert _value_sig(plain, cls) == "Protected"
    assert _value_sig(climbed, cls) != _value_sig(plain, cls)
    assert _value_sig(climbed, None) != _value_sig(str(climbed), None)


# --- 4b round 8 (joint round: Astra J01-J03, Hydrogen's caret edge; flag receivers through the scoped bindings) ------

@pytest.mark.parametrize("code,decision,rule", [
    (f"import os\ndef f():\n    import os as flags\n    os.open({_S}, flags.O_WRONLY)\n", "deny",
     "DENY-PROTECTED-WRITE"),  # J01 (deny at 7b0830e)
    (f"import os\ndef f():\n    import os as flags\n    os.open({_S}, flags.O_RDONLY)\n", "allow", None),  # J01
    (f"import os\nimport os as o\ndef f(o):\n    os.open(path={_S}, flags=o.O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # J02 (ask at 7b0830e)
    (f"import os\nimport os as o\ndef f(o):\n    os.open({_S}, o.O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),
    (f"import os\nimport os as o\ndef f(o):\n    os.open({_S}, o.O_WRONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),
    (f"import os\ndef f(O_RDONLY):\n    os.open({_S}, O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
    (f"import os\ndef f():\n    from os import O_WRONLY\n    os.open({_S}, O_WRONLY)\n", "deny",
     "DENY-PROTECTED-WRITE"),  # a function-local from-import is proof
    (f"import os\nx = os\nos.open({_S}, x.O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),  # `x = os` once
])
def test_round8_scripts(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r8.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


@pytest.mark.parametrize("tool,command,decision,rule", [
    ("Bash", "uv --directory .claude run cmd /c echo a^>b > notes.txt", "allow", None),  # J03 / Hydrogen
    ("Bash", "uv --directory .claude run cmd /c echo ^> x > notes.txt", "allow", None),
    ("PowerShell", "uv --directory .claude run cmd /c echo a^>b > notes.txt", "allow", None),
    ("PowerShell", "uv --directory .claude run cmd /c echo ^> x > notes.txt", "allow", None),
    # bash has no caret escape: its own `>` writes the file (live test: `cmd //c echo ^> f` from bash creates f)
    ("Bash", "cmd /c echo ^> .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),  # allow at 7b0830e
    # PowerShell passes `^>` to cmd as text (live test: printed "> path", no file)
    ("PowerShell", "cmd /c echo ^> .claude\\settings.json", "allow", None),
    ("PowerShell", "uv --directory src run cmd /c echo ^> x > .claude/settings.json", "deny", "DENY-PROTECTED-WRITE"),
])
def test_round8_commands(env: dict[str, Path], tool: str, command: str, decision: str, rule: str | None) -> None:
    d = _cc(env, tool, command)
    assert (d.decision, d.rule_id) == (decision, rule), (command, d)



# --- 4b round 9 (fresh Astra review: a flag counts when its provenance from os/posix/nt is established) -------------

@pytest.mark.parametrize("code,decision,rule", [
    (f"import os\ndef f():\n    import os as flags\n    x = flags\n    os.open({_S}, x.O_RDONLY)\n", "allow",
     None),  # F01 (allow at 7b0830e)
    (f"import os\ndef f():\n    import os as flags\n    x = flags\n    os.open({_S}, x.O_WRONLY)\n", "deny",
     "DENY-PROTECTED-WRITE"),
    (f"import os\nfrom os import O_RDONLY\nos.open(path={_S}, flags=O_RDONLY)\n", "allow", None),  # F02
    (f"import os\nfrom os import O_RDONLY\nos.open({_S}, O_RDONLY)\n", "allow", None),
    (f"import os\ndef f():\n    from os import O_RDONLY\n    os.open(path={_S}, flags=O_RDONLY)\n", "allow", None),
    (f"import os\nimport posix\nos.open(path={_S}, flags=posix.O_RDONLY)\n", "allow", None),
    (f"import os\nos.open({_S}, O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # no provenance
    (f"import os\nfrom os import O_WRONLY\nos.open(path={_S}, flags=O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),
    (f"import os\nx = y = os\nos.open({_S}, x.O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
    (f"import os\ndef f(a):\n    x = a\n    os.open({_S}, x.O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),
])
def test_round9_flag_provenance(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r9.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


# --- 4b round 10 (fresh Astra round-9 F03: a parameter stays unknown even when the function also assigns it) -------

@pytest.mark.parametrize("code,decision,rule", [
    (f"import os\ndef f(a):\n    os.open({_S}, a.O_RDONLY)\n    a = os\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # F03
    (f"import os\ndef f(a):\n    a = os\n    os.open(path={_S}, flags=a.O_RDONLY)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),
    (f"import os\nx1 = os\nx2 = x1\nx3 = x2\nx4 = x3\nx5 = x4\nx6 = x5\nx7 = x6\nx8 = x7\nos.open({_S}, x8.O_RDONLY)\n", "allow", None),  # eight single aliases: followed
    (f"import os\nx1 = os\nx2 = x1\nx3 = x2\nx4 = x3\nx5 = x4\nx6 = x5\nx7 = x6\nx8 = x7\nx9 = x8\nos.open({_S}, x9.O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # nine: past the bound, unknown
    (f"import os\nx1 = os\nx2 = x1\nx3 = x2\nx4 = x3\nx5 = x4\nx6 = x5\nx7 = x6\nx8 = x7\nos.open({_S}, x8.O_WRONLY)\n", "deny", "DENY-PROTECTED-WRITE"),
    (f"import os\na = b\nb = a\nos.open({_S}, a.O_RDONLY)\n", "force_ask", "ESC-SCRIPT-PROTECTED"),  # a cycle
    (f"import os\nimport nt\nos.open({_S}, nt.O_RDONLY)\n", "allow", None),
    (f"import os\nimport nt\nos.open(path={_S}, flags=nt.O_RDONLY)\n", "allow", None),
    (f"import os\nfrom os import O_RDONLY as R\nos.open(path={_S}, flags=R)\n", "force_ask",
     "ESC-SCRIPT-PROTECTED"),  # a renamed import stays no proof, keyword form too
])
def test_round10_flag_provenance(env: dict[str, Path], code: str, decision: str, rule: str | None) -> None:
    d = _script(env, code, "r10.py")
    assert (d.decision, d.rule_id) == (decision, rule), (code, d)


def test_round10_double_caret_redirect_is_the_cmd_childs(env: dict[str, Path]) -> None:
    # Hydrogen round 10: live test: PowerShell passes `^>` and `^^>` on as text; cmd reads `^^` as a caret and does
    # the `>` itself, in its own folder, so the file lands in .claude/hooks
    d = _cc(env, "PowerShell", 'uv --directory .claude/hooks run cmd /c echo "a" ^^> notes.txt')
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d
