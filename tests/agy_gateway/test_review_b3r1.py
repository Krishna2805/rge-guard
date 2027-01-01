"""Batch 3 review 1: hostile review of the batch 2 P5 classifier changes (Gemini 4 Hydrogen xhigh, leads H-Rn; GPT-6
Astra max, leads A-Rn). Every case here was reproduced through the real hooks before the fix (dev/B3/review1/
repro_*.log). PowerShell/cmd cases go through the Antigravity hook; bash cases through the Claude Code adapter in bash
mode with the same (Antigravity) rules.
"""

from __future__ import annotations

import subprocess
import sys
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


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    (w / "docs").mkdir(parents=True)
    (w / "src").mkdir()
    (w / "sub").mkdir()
    (w / ".agents").mkdir()
    (w / "docs" / "guide.md").write_text("x", encoding="utf-8")
    (w / "src" / "evil.ps1").write_text("Set-Content docs\\guide.md 'x'\n", encoding="utf-8")
    return w


def _ps(ws: Path, cmd: str, cwd: Any = "ws") -> Any:
    args: dict[str, Any] = {"CommandLine": cmd}
    if cwd == "ws":
        args["Cwd"] = str(ws)
    elif cwd is not None:
        args["Cwd"] = cwd
    payload = {"workspacePaths": [str(ws)],
               "artifactDirectoryPath": str(ws.parent / "home" / ".gemini" / "antigravity" / "brain" / "c1"),
               "toolCall": {"name": "run_command", "args": args}}
    return decide(payload, POLICY, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


def _bash(ws: Path, cmd: str) -> Any:
    return decide_cc({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(ws)}, session_root=str(ws),
                     home=str(ws.parent / "home"), package_dir=PKG_DIR, now=NOW, policy_text=POLICY)


PS_DENY = [
    # Start-Process
    ("H-R3", "Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', \"Set-Content -LiteralPath 'docs\\guide.md' -Value 'x'\""),
    ("H-R4", "Start-Process powershell.exe -ArgumentList '-Command','$d=\"docs\";Remove-Item \"$d\\guide.md\"'"),
    ("H-R5", "start cmd.exe '/c \"rd /s /q docs\"'"),
    ("H-R6", "Start-Process cmd.exe -ArgumentList '/c echo secret' -RedirectStandardOutput docs\\out.txt"),
    ("H-R7", "Start-Process cmd.exe '/c del guide.md' -Wo docs"),
    ("A-R2", "Start-Process cmd.exe -ArgumentList '/c echo changed' -Wait > docs\\a.md"),
    ("A-R3", "Start-Process cmd.exe -ArgumentList '/c', 'del', 'docs\\a.md' -Wait"),
    ("A-R4", "Start-Process cmd.exe -a '/c del docs\\a.md' -Wait"),
    ("A-R5", "Start-Process cmd.exe -ArgumentList:'/c del docs\\a.md' -Wait"),
    # PowerShell variables
    ("H-R11", "$d='docs'; Write-Output $(Remove-Item \"$d\\guide.md\")"),
    ("H-R12", "$a='src'; if ($true) { $a='do' }; Remove-Item \"${a}cs\\guide.md\""),
    ("A-R8", "$d='src'; if ($true) { $d='docs' }; Set-Content \"$d\\a.md\" x"),
    ("H-R14", "$env:RGE_A='docs'; cmd /c \"del %RGE_A%\\guide.md\""),
    ("A-R6", "$env:RGE_D='docs'; cmd /c 'set RGE_D=src&del %RGE_D%\\a.md'"),
    ("H-R15", "$d='do'; $d+='cs'; Remove-Item \"$d\\guide.md\""),
    ("H-R16", "[string]$a='do'; [string]$b='cs'; Remove-Item \"$a$b\\guide.md\""),
    ("H-R16b", "$script:a='docs'; Remove-Item \"$script:a\\guide.md\""),
    ("H-R17", "$d='docs'; Remove-Item .\\$d\\guide.md"),
    ("H-R18", "$a='docs'; Remove-Item \"$($a)\\guide.md\""),
    ("H-R19", "Set-Content (('do') + ('cs\\guide.md')) 'y'"),
    ("A-R23", "Set-Content -LiteralPath (('do'+'cs\\a.md')) -Value x"),
    ("H-R20", "Set-Content (Join-Path 'docs' 'my file.md') 'y'"),
    ("H-R20b", "Set-Content (Join-Path -ChildPath 'guide.md' -Path 'docs') 'y'"),
    ("H-R22", "$a = \"${PWD}\\do\"; $b = 'cs\\guide.md'; Set-Content ($a + $b) 'y'"),
    ("A-R9", "$f='src\\a.tmp'; foreach ($f in (Get-ChildItem docs -File)) { Remove-Item $f.FullName }"),
    # cmd
    ("H-R30", 'cmd /c "for /r . %f in (guide.md) do del %f"'),
    ("A-R17", 'cmd /c "for /r . %f in (*.md) do del %f"'),
    ("H-R31", 'cmd /c "for %f in (do) do (echo ok & del %fcs\\guide.md)"'),
    ("H-R32", 'cmd /c "for %f in (docs=src) do del %f\\guide.md"'),
    ("H-R33", 'cmd /c "((for %f in (docs\\guide.md) do del %f))"'),
    ("H-R34", 'cmd /c "for /l %i in (1,1,1) do del docs\\guide.md"'),
    ("A-R18", 'cmd /c "for %f in (src\\docs) do echo changed>%~nxf\\a.md"'),
    ("A-R19", 'cmd /c "for %d in (do) do del %dcs\\a.md"'),
    ("A-R20", "cmd /c \"for /f %x in ('del docs\\a.md') do echo %x\""),
    ("A-R12", 'cmd /c "set rge_tmp=x>docs\\a.md"'),
    ("H-R37", "cmd /v:on /c 'set a=\"do\"&set b=\"cs\"&del !a!!b!\\guide.md'"),
    ("H-R39", "cmd /v:on /c \"set a=do& set b=cs& powershell -Command Set-Content '!a!!b!\\guide.md' x\""),
    ("H-R40", 'cmd /v:on /c "set a=docs_x& del !a:~0,4!\\guide.md"'),
    ("H-R40b", 'cmd /v:on /c "set a=src& del !a:src=docs!\\guide.md"'),
    ("dir-wildcard", 'cmd /c "for /d %x in (d*) do rd /s /q %x"'),
    # Hydrogen's extra candidates (named only; dev/B3/review1/leads_extra.py)
    ("X-atfor", 'cmd /c "@for %f in (docs\\guide.md) do @del %f"'),
    ("X-atset", 'cmd /v:on /c "@set a=docs& del !a!\\guide.md"'),
    ("X-for-set", 'cmd /v:on /c "for %f in (1) do set a=docs& del !a!\\guide.md"'),
    ("X-for-d", 'cmd /c "for /d %x in (*) do rd /s /q %x"'),
    ("X-paren-set", 'cmd /v:on /c "(set a=docs) & del !a!\\guide.md"'),
    ("X-sp-colon", "Start-Process -FilePath:cmd.exe -ArgumentList:'/c del docs\\guide.md' -Wait:$true"),
]

PS_ALLOW = [
    ("H-R9", "Start-Process rg -ArgumentList '\"->\"','docs\\guide.md'"),
    ("H-R23", "$d = 'docs'; $x = '$d'; $y = Set-Content \"$x\\guide.md\" 'ok'"),
    ("H-R24", "$a = 'docs'; Set-Content \"!a!\\x.md\" 'y'"),
    ("H-R35", 'cmd /c "for /l %i in (1,1,3) do echo %i > src\\out_%i.txt"'),
    ("H-R36", "cmd /c echo ^> docs\\guide.md"),
    ("A-R24", 'cmd /c "echo safe ^> docs\\a.md"'),
    ("H-R38", 'cmd /v:on /c "set d=docs& set /a d=1& del !d!\\a.tmp"'),
    # look-alikes that must keep working
    ("straight-line latest wins", "$a='docs'; $a='src'; Set-Content \"$a\\x.txt\" 'y'"),
    ("if-block src only", "if ($true) { $a='src' }; Remove-Item \"$a\\x.tmp\""),
    ("start-process plain", "Start-Process notepad.exe -ArgumentList 'src\\a.py'"),
    ("start-process wait", "Start-Process -FilePath python -ArgumentList 'src\\app.py' -Wait -NoNewWindow"),
    ("start-process array src", "Start-Process cmd.exe -ArgumentList '/c', 'del', 'src\\a.tmp' -Wait"),
    ("start-process redirect src", "Start-Process cmd.exe -ArgumentList '/c echo hi' -RedirectStandardOutput src\\out.txt -Wait"),
    ("cmd for log files", 'cmd /c "for %f in (*.log) do del %f"'),
    ("cmd for /l echo", 'cmd /c "for /l %i in (1,1,3) do echo %i"'),
    ("cmd caret ampersand", "cmd /c echo a^&b"),
    ("cmd for /r src", 'cmd /c "for /r src %f in (*.tmp) do del %f"'),
    ("ps join-path src", "Set-Content (Join-Path 'src' 'my file.md') 'y'"),
    ("ps nested parens src", "Set-Content (('sr') + ('c\\a.md')) 'y'"),
    ("foreach src", "foreach ($f in (Get-ChildItem src -File)) { Write-Output $f.FullName }"),
    # CC replay #2318: backtick-escaped quotes inside a double-quoted -ArgumentList item
    ("cc #2318 backtick quotes", 'Start-Process -FilePath python -ArgumentList "`"src\\a.py`" x" -Wait -NoNewWindow'),
    # corpus regressions of the first fix pass (dev/B3/corpus_compare_r1.log)
    ("corpus #769 method call", '[FileUtil]::WhoIsLocking("C:\\Files\\x\\baseline_model.py")'),
]


def test_corpus_3938_here_string_text_is_never_folded() -> None:
    """Corpus #3938: folding rewrote text inside a single-quoted here-string (its stray quotes desynchronised the
    quote tracking), which changed the Python code piped to the interpreter."""
    from rge.agy.adapter import _fold_concat

    cmd = "@'\nit's (1)\nx = ('do' + 'cs/a.md')\n'@ | python -"
    assert _fold_concat(cmd, "c:/w") == cmd

BASH_DENY = [
    ("H-R10", 'd=docs; (rm "$d/guide.md")'),
    ("H-R13", 'd=docs; true || d=src; rm "$d/guide.md"'),
    ("A-R14", 'd=docs; false && d=src; rm "$d/a.md"'),
    ("A-R15", 'd=docs; d=src | cat; rm "$d/a.md"'),
    ("H-R15b", 'd=do; d+=cs; rm "$d/guide.md"'),
    ("H-R26", "d=$'docs'; rm \"$d/guide.md\""),
    ("H-R27", "d='do''cs'; rm \"$d/guide.md\""),
    ("H-R28", 'export a=do; export b=cs; rm "$a$b/guide.md"'),
    ("A-R16", 'd=src; export d=docs; rm "$d/a.md"'),
    ("H-R29", 'd="src docs"; rm -rf $d'),
    ("A-R13", "d='src/a.tmp docs/a.md'; rm $d"),
    ("A-R11", "rge_tmp=x>docs/a.md"),
    ("X-envprefix", "a=do b=cs bash -c 'rm \"$a$b/guide.md\"'"),
    # CC replay #4132 (pre-existing gap): commands after bash keywords and in conditions were never classified
    ("kw-do", "for s in a b; do rm docs/x; done"),
    ("kw-while-do", "while true; do rm docs/x; done"),
    ("kw-else", "if true; then echo; else rm docs/x; fi"),
    ("kw-if-condition", "if rm docs/x; then echo ok; fi"),
    ("kw-while-condition", "while rm docs/x; do sleep 1; done"),
    ("for values", 'for s in docs src; do rm -rf "$s"; done'),
    ("cc #4132 shape", 'DST=.agents/rules; for s in a b; do cp -r "src/$s" "$DST/$s"; done'),
    ("X-backslash", 'd=do\\cs; rm "$d/guide.md"'),
]

BASH_ALLOW = [
    ("X-unset", 'd=docs; unset d; rm "$d/a.tmp"'),
    ("for echo", 'for s in docs src; do echo "$s"; done'),
    ("for src glob", 'for f in src/*.tmp; do rm "$f"; done'),
    ("if test then rm src", "if [ -f src/a.tmp ]; then rm src/a.tmp; fi"),
    ("A-R25", "s='>docs/a.md'; printf '%s\\n' $s"),
    ("bash straight-line latest wins", 'd=docs; d=src; rm "$d/a.tmp"'),
    ("bash subshell src", 'd=src; (rm "$d/a.tmp")'),
    ("bash words", "s='hello world'; printf '%s\\n' $s"),
]


@pytest.mark.parametrize("rid,cmd", PS_DENY, ids=[r for r, _ in PS_DENY])
def test_ps_cmd_denied(ws: Path, rid: str, cmd: str) -> None:
    assert _ps(ws, cmd).decision == "deny", (rid, _ps(ws, cmd))


@pytest.mark.parametrize("rid,cmd", PS_ALLOW, ids=[r for r, _ in PS_ALLOW])
def test_ps_cmd_allowed(ws: Path, rid: str, cmd: str) -> None:
    assert _ps(ws, cmd).decision == "allow", (rid, _ps(ws, cmd))


@pytest.mark.parametrize("rid,cmd", BASH_DENY, ids=[r for r, _ in BASH_DENY])
def test_bash_denied(ws: Path, rid: str, cmd: str) -> None:
    assert _bash(ws, cmd).decision == "deny", (rid, _bash(ws, cmd))


def test_bash_loop_copy_into_skills_asks(ws: Path) -> None:
    # the original #4132 command: .agents/skills holds instruction files, which ask since batch 4 item 4
    d = _bash(ws, 'DST=.agents/skills; for s in a b; do cp -r "src/$s" "$DST/$s"; done')
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-INSTRUCTIONS-WRITE"), d


@pytest.mark.parametrize("rid,cmd", BASH_ALLOW, ids=[r for r, _ in BASH_ALLOW])
def test_bash_allowed(ws: Path, rid: str, cmd: str) -> None:
    assert _bash(ws, cmd).decision == "allow", (rid, _bash(ws, cmd))


def test_r8_start_process_quoted_program_path_inspects_script(ws: Path) -> None:
    cmd = "Start-Process \"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -ArgumentList '-File','src\\evil.ps1'"
    assert _ps(ws, cmd).decision == "force_ask"


@pytest.mark.parametrize("cwd", [None, "sub"])
def test_r21_get_location_without_absolute_cwd(ws: Path, cwd: Any) -> None:
    """No Cwd: the command runs in the workspace root (same base rule as script inspection). Relative Cwd: joined to it."""
    rel = "docs\\guide.md" if cwd is None else "..\\docs\\guide.md"
    assert _ps(ws, f"$p = Join-Path (Get-Location) '{rel}'; Set-Content $p 'y'", cwd=cwd).decision == "deny"


_CHILD = r'''
import sys
from datetime import datetime, timezone
sys.path.insert(0, sys.argv[1])
from rge.agy.hook import decide
policy = open(sys.argv[2], encoding="utf-8").read()
cmd = sys.stdin.read()
d = decide({"workspacePaths": [sys.argv[3]], "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": sys.argv[3]}}},
           policy, datetime(2026, 12, 11, tzinfo=timezone.utc), home=sys.argv[3] + "_home", package_dir=sys.argv[1] + "/rge")
print(d.decision)
'''
_ITEMS = " ".join(str(i) for i in range(300))
_BIG = "set a=x&" + "&".join(["set a=" + "!a!" * 10] * 10) + "&echo ok"


@pytest.mark.parametrize("rid,cmd", [
    ("H-R1", "for " + "/a " * 45),
    ("A-R26", 'cmd /c "for ' + "/d " * 45 + 'x"'),
    ("H-R2", f'cmd /c "for %a in ({_ITEMS}) do for %b in ({_ITEMS}) do del src\\a"'),
    ("A-R27", 'cmd /v:off /c "' + _BIG + '"'),
], ids=["H-R1", "A-R26", "H-R2", "A-R27"])
def test_crafted_commands_decide_quickly(ws: Path, rid: str, cmd: str) -> None:
    """A regex hang holds the GIL, so it is measured in a child process with a hard timeout."""
    child = ws.parent / "child.py"
    child.write_text(_CHILD, encoding="utf-8")
    policy = ws.parent / "p.agsl"
    policy.write_text(POLICY, encoding="utf-8")
    try:
        p = subprocess.run([sys.executable, str(child), str(REPO_ROOT / "src"), str(policy), str(ws)], input=cmd,
                           capture_output=True, text=True, timeout=30)  # a hang never ends; a busy machine needs > 10
    except subprocess.TimeoutExpired:
        pytest.fail(f"{rid}: no decision within 30 s")
    assert p.returncode == 0, p.stderr[-500:]
    assert p.stdout.strip() in ("allow", "deny", "force_ask")


# --- review 2 (Hydrogen H2-Rn, reproduced: dev/B3/review2/repro_h_shell.log) -----------------------------------
_c1 = "".join(f"if($c{i}){{$a='x{i}'}}; " for i in range(2, 5))
_c2 = "".join(f"if($c{i}){{$b='y{i}'}}; " for i in range(2, 5))
R2_PS_DENY = [
    ("A2-R24 cmd start /d", "cmd /c 'start \"\" /b /wait /d \"docs\" cmd /c del \"guide.md\"'"),
    ("A2-R24 cmd start /dDIR", "cmd /c 'start /ddocs cmd /c del guide.md'"),
    # CC replay #408 (pre-existing): grouped pipelines and member access on a group
    ("group pipe write", "(Get-Content src\\b.txt | Set-Content docs\\guide.md).Length"),
    ("group delete", "(Remove-Item docs\\guide.md).Count"),
    ("group pipe out-file", "(Get-Content src\\b.txt | Out-File docs\\guide.md)"),
    ("assign group pipe write", "$x = (Get-Content src\\b.txt | Set-Content docs\\guide.md)"),
    ("group then statement", "(Get-Content src\\b.txt).Length; Remove-Item docs\\guide.md"),
    ("H2-R17", "$a = 'do'; $b = 'cs'; Set-Content \"$($a + $b + '\\guide.md')\" 'x'"),
    ("H2-R18", "foreach ($f in @('docs\\guide.md')) { Remove-Item $f }"),
    ("H2-R19", "'docs' | ForEach-Object { Set-Content \"$_\\guide.md\" 'x' }"),
    ("H2-R20", 'cmd /c "if 1==1 del docs\\guide.md"'),
    ("H2-R20b", 'cmd /c "if exist . (del docs\\guide.md)"'),
    ("H2-R21", "if (Set-Content 'docs\\guide.md' 'x') {}"),
    ("H2-R22", 'if ("`"") { Remove-Item docs\\guide.md }'),
    ("H2-R23", "Set-Content src\\b.txt,docs\\guide.md 'x'"),
    ("H2-R24", "Start-Process powershell.exe -ArgumentList @('-Command', '$d=\"docs\"; Remove-Item \"$d\\guide.md\"')"),
    ("H2-R25", 'cmd /c "echo ( & del docs\\guide.md & echo )"'),
    ("H2-R26", 'cmd /v:on /c "(for %f in (docs) do set d=%f) & del !d!\\guide.md"'),
    ("H2-x powershell -com", "powershell -com \"Remove-Item docs\\guide.md\""),
    ("H2-x for /f delims", 'cmd /c "for /f "delims=," %x in ("src,docs") do del %x\\guide.md"'),
    ("H2-x set redirect expanded", 'cmd /v:on /c "set a=docs& set x=1>!a!\\guide.md"'),
]
_c3 = "".join(f"if($c{i}){{$a='p{i}'; $b='q{i}'; $e='r{i}'}}; " for i in range(2, 6))
R2_PS_ASK_OR_DENY = [
    # 5 * 5 * 5 combinations > the cap: docs needs all three changed at once, so only the truncation prompt catches it
    ("H2-R31 truncated", "$a='src'; $b='tmp'; $e='x'; if($c1){$a='d'}; if($c1){$b='oc'}; if($c1){$e='s'}; " + _c3
     + "Remove" + "-Item \"$a$b$e\\guide.md\""),
    ("H2-R31", "$a='src'; if($c1){$a='d'}; " + _c1 + "$b='tmp'; if($c1){$b='ocs'}; " + _c2 + "Remove-Item \"$a$b\\guide.md\""),
]
R2_PS_ALLOW = [
    ("group member read", "(Get-Content docs\\guide.md).Length"),
    ("group pipe read", "(Get-Content docs\\guide.md | Select-String x).Line"),
    ("assign group read", "$n = (Get-Content docs\\guide.md).Count"),
    ("group listing", "(Get-ChildItem docs).Name"),
    ("group index", "(Get-Content docs\\guide.md)[0]"),
    ("group method", "(Get-Content docs\\guide.md -Raw).Trim()"),
    ("H2-R34", "$d = 'docs'; @'\nx = \"it's\"\nopen(\"out/log.txt\", \"w\").write(\"$d/guide.md\")\n'@ | python -"),
    ("H2-R35", "Start-Process rg -ArgumentList '->\"','docs\\guide.md' -Wait"),
    ("H2-R36", 'cmd /c "for /l %i in (1,1,40) do echo %i > src\\out_%i.txt"'),
    ("H2-R42", "(" * 300 + "echo ok" + ")" * 300),
    ("H2-R44", 'cmd /c "for /l %i in (' + "1" * 4305 + ",1," + "1" * 4305 + ') do echo %i"'),
    ("if condition is a test", "if ($x -eq 'docs') { Write-Output 1 }"),
    ("if test-path", "if (Test-Path docs\\guide.md) { Get-Content docs\\guide.md }"),
    ("cmd if exist read", 'cmd /c "if exist docs\\guide.md type docs\\guide.md"'),
    ("echo with parens", 'cmd /c "echo (hello) & echo done"'),
]
R2_BASH_DENY = [
    ("H2-R27", "unset x > docs/guide.md"),
    ("H2-R28", 'if true; then d=docs; else d=src; fi; rm "$d/guide.md"'),
    ("H2-R28b", 'if true; then d=docs; e=1; else d=src; fi; rm "$d/guide.md"'),
    ("H2-R29", 'd=docs; for s in "$d"; do rm "$s/guide.md"; done'),
    ("H2-R29b", 'for s in {docs,src}; do rm "$s/guide.md"; done'),
    ("H2-R30", "d=docs; rm -rf {$d,src}/guide.md"),
    ("H2-x prefix with expansion", 'a=do; b="${a}cs" bash -c \'rm "$b/guide.md"\''),
    ("H2-x redirect after assignment", 'd=docs; x=1 > "$d/guide.md"'),
]
R2_BASH_ALLOW = [
    ("H2-R32", 'if [[ "$x" > "docs/a" ]]; then echo ok; fi'),
    ("H2-R33", 'while IFS= read -r line; do echo "$line"; done < docs/README.md'),
    ("brace group still a group", 'd=src; { rm "$d/a.tmp"; }'),
]


@pytest.mark.parametrize("rid,cmd", R2_PS_DENY, ids=[r for r, _ in R2_PS_DENY])
def test_r2_ps_cmd_denied(ws: Path, rid: str, cmd: str) -> None:
    assert _ps(ws, cmd).decision == "deny", (rid, _ps(ws, cmd))


@pytest.mark.parametrize("rid,cmd", R2_PS_ASK_OR_DENY, ids=[r for r, _ in R2_PS_ASK_OR_DENY])
def test_r2_ps_not_allowed(ws: Path, rid: str, cmd: str) -> None:
    assert _ps(ws, cmd).decision in ("deny", "force_ask"), (rid, _ps(ws, cmd))


@pytest.mark.parametrize("rid,cmd", R2_PS_ALLOW, ids=[r for r, _ in R2_PS_ALLOW])
def test_r2_ps_cmd_allowed(ws: Path, rid: str, cmd: str) -> None:
    assert _ps(ws, cmd).decision == "allow", (rid, _ps(ws, cmd))


@pytest.mark.parametrize("rid,cmd", R2_BASH_DENY, ids=[r for r, _ in R2_BASH_DENY])
def test_r2_bash_denied(ws: Path, rid: str, cmd: str) -> None:
    assert _bash(ws, cmd).decision == "deny", (rid, _bash(ws, cmd))


@pytest.mark.parametrize("rid,cmd", R2_BASH_ALLOW, ids=[r for r, _ in R2_BASH_ALLOW])
def test_r2_bash_allowed(ws: Path, rid: str, cmd: str) -> None:
    assert _bash(ws, cmd).decision == "allow", (rid, _bash(ws, cmd))


@pytest.mark.parametrize("rid,cmd", [
    ("H2-R41", "echo " + "(" * 1500 + "$x" + ")" * 1500),
], ids=["H2-R41"])
def test_r2_crafted_commands_decide_quickly(ws: Path, rid: str, cmd: str) -> None:
    test_crafted_commands_decide_quickly(ws, rid, cmd)


def test_r2_heredoc_markers_decide_quickly(ws: Path) -> None:
    """H2-R45 (Claude Code bash heredoc scanner, pre-existing): many `<<EOF` markers on one line."""
    import time

    t0 = time.process_time()  # CPU time: other work on the machine does not count
    _bash(ws, "echo '" + "<<EOF " * 10000 + "'")
    assert time.process_time() - t0 < 5


# --- Astra review 2 (A2-Rn) shell leads, reproduced in dev/B3/review2/repro_a_shell.log ---------------------------

@pytest.mark.parametrize("rid,cmd", [
    ("A2-R21 hex escape", "d=$'\\x2eagents'; rm -f \"$d/a.md\""),
    ("A2-R21 octal escape", "d=$'\\056agents'; rm -f \"$d/a.md\""),
    ("A2-R21 unicode escape", "d=$'\\u002eagents'; rm -f \"$d/a.md\""),
    ("A2-R21 direct argument", "rm -f $'\\x2eagents/a.md'"),
])
def test_a2_bash_ansi_c_escapes_are_decoded(ws: Path, rid: str, cmd: str) -> None:
    assert _bash(ws, cmd).decision == "deny", (rid, _bash(ws, cmd))


def test_a2_r19_more_loop_values_than_kept_prompts(ws: Path) -> None:
    safe = " ".join(f"safe{i}" for i in range(8))
    d = _bash(ws, f'for d in {safe} .agents; do rm -f "$d/a.md"; done')
    assert d.decision in ("deny", "force_ask"), d


def test_a2_r19_ps_foreach_over_many_literals_prompts(ws: Path) -> None:
    items = ",".join(f"'s{i}'" for i in range(8)) + ",'docs'"
    d = _ps(ws, f"foreach ($d in @({items})) {{ Set-Content \"$d\\guide.md\" 'x' }}")
    assert d.decision in ("deny", "force_ask"), d


def test_a2_r19_few_loop_values_still_allowed(ws: Path) -> None:
    d = _bash(ws, 'for d in src out; do rm -f "$d/a.md"; done')
    assert d.decision == "allow", d


# CC replay b3_s3: read-only loops over many literal items must not prompt (A2-R19 fix was too wide)
_items15 = " ".join(f"f{i}.py" for i in range(15))


def test_long_read_only_bash_loop_is_allowed(ws: Path) -> None:
    assert _bash(ws, f'for s in {_items15}; do grep -c x "src/$s"; done').decision == "allow"


def test_long_bash_loop_with_a_protected_item_denies(ws: Path) -> None:
    items = " ".join(f"s{i}" for i in range(11)) + " .agents " + " ".join(f"t{i}" for i in range(3))
    assert _bash(ws, f'for d in {items}; do rm -f "$d/a.md"; done').decision == "deny"


def test_long_read_only_ps_foreach_is_allowed(ws: Path) -> None:
    items = ",".join(f"'f{i}.txt'" for i in range(15))
    assert _ps(ws, f"foreach ($v in {items}) {{ Get-Content \"src\\$v\" }}").decision == "allow"


def test_long_ps_foreach_with_a_docs_item_denies(ws: Path) -> None:
    items = ",".join(f"'s{i}'" for i in range(12)) + ",'docs'"
    assert _ps(ws, f"foreach ($d in {items}) {{ Set-Content \"$d\\guide.md\" 'x' }}").decision == "deny"


def test_loop_beyond_the_kept_values_still_prompts(ws: Path) -> None:
    items = " ".join(f"s{i}" for i in range(70)) + " .agents"
    assert _bash(ws, f'for d in {items}; do rm -f "$d/a.md"; done').decision in ("deny", "force_ask")
