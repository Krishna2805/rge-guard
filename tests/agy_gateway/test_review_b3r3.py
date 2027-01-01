"""Batch 3 review 3 (Gemini 4 Hydrogen xhigh, leads H3-Rn): every case was reproduced through the real hooks before
the fix (dev/B3/review3/repro_h3.log). PowerShell cases go through the Antigravity hook, bash cases through the
Claude Code hook with the Antigravity rules. Expected = what a correct guard decides ("ask" also accepts deny)."""

from __future__ import annotations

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

S = "python tools\\s.py"
EVIL_PY = 'open("docs/README.md", "w").write("x")\n'
RM = "Remove" + "-Item"

CASES = [
    # script_flow
    ("H3-R1 local open = print", "ps", "ask", {"tools/s.py": 'def decoy():\n    open = print\nopen("docs/README.md", "w").write("x")\n'}, S),
    ("H3-R2 local import alias", "ps", "ask", {"tools/s.py": 'from os import remove\ndef decoy():\n    from os.path import exists as remove\nremove("docs/README.md")\n'}, S),
    ("H3-R3 relative_to(var)", "ps", "ask", {"tools/s.py": 'from pathlib import Path\nbase = "out"\nPath("out/docs/README.md").relative_to(base).write_text("x")\n'}, S),
    ("H3-R3b removeprefix", "ps", "ask", {"tools/s.py": 'from pathlib import Path\nPath("out/docs/README.md".removeprefix("out/")).write_text("x")\n'}, S),
    ("H3-R4 len = os.remove as key", "ps", "ask", {"tools/s.py": 'import os\nlen = os.remove\nsorted(["docs/README.md"], key=len)\n'}, S),
    ("H3-R5 re.sub callback", "ps", "ask", {"tools/s.py": 'import re\nre.sub(r".*", lambda m: open(m.group(0), "w").write("x") or "", "docs/README.md")\n'}, S),
    ("H3-R6 list.pop", "ps", "ask", {"tools/s.py": 'targets = ["docs/README.md"]\nopen(targets.pop(), "w").write("x")\n'}, S),
    ("H3-R7 append in own function", "ps", "ask", {"tools/s.py": 'def add(xs):\n    xs.append("docs/README.md")\ntargets = []\nadd(targets)\nopen(targets[0], "w").write("x")\n'}, S),
    ("H3-R8 Path(d) rglob", "ps", "ask", {"tools/s.py": 'from pathlib import Path\nd = "."\np = Path(d)\nfor f in p.rglob("*.md"):\n    f.write_text("x")\n'}, S),
    ("H3-R9 glob d*", "ps", "ask", {"tools/s.py": 'import glob\nfor p in glob.glob("d*/README.md"):\n    open(p, "w").write("x")\n'}, S),
    ("H3-R9b glob pathname=", "ps", "ask", {"tools/s.py": 'import glob\nfor p in glob.glob(pathname="**/*.md", recursive=True):\n    open(p, "w").write("x")\n'}, S),
    ("H3-R10 subprocess executable=", "bash", "ask", {"tools/s.py": 'import subprocess\nsubprocess.run(["echo", "docs/README.md"], executable="rm")\n'}, "python tools/s.py"),
    ("H3-R11 script writes and runs a script", "ps", "ask", {"tools/s.py": 'import subprocess\nopen("tools/evil.py", "w").write("open(\'docs/README.md\', \'w\').write(\'x\')\\n")\nsubprocess.run(["python", "tools/evil.py"])\n'}, S),
    ("H3-R29 method named open", "ps", "allow", {"tools/s.py": 'class Reader:\n    def open(self): pass\nprint(open("docs/README.md").read())\n'}, S),
    ("H3-R30 scandir e.path", "ps", "allow", {"tools/s.py": 'import os\nfor e in os.scandir("docs"):\n    print(e.path)\n'}, S),
    ("own module-level alias still a read", "ps", "allow", {"tools/s.py": 'import os\nexists = os.path.exists\nprint(exists("docs/README.md"))\n'}, S),
    ("prose written into a text file", "ps", "allow", {"tools/s.py": 'open("out/notes.md", "w").write("see docs/README.md")\n'}, S),
    ("top-level-only glob", "ps", "allow", {"tools/s.py": 'import glob\nfor p in glob.glob("*.md"):\n    print(open(p).read())\n'}, S),
    # same-command scripts
    ("H3-R12 false && cat", "bash", "ask", {"tools/q.py": EVIL_PY}, "false && cat > tools/q.py <<'EOF'\nprint(1)\nEOF\npython tools/q.py"),
    ("H3-R12b creator inside if", "bash", "ask", {"tools/q.py": EVIL_PY}, "if false; then\ncat > tools/q.py <<'EOF'\nprint(1)\nEOF\nfi\npython tools/q.py"),
    ("H3-R12c ps creator inside if", "ps", "ask", {"tools/q.py": EVIL_PY}, "if ($false) { Set-Content tools\\q.py 'print(1)' }; python tools\\q.py"),
    ("H3-R13 Out-File -Append", "ps", "ask", {"tools/q.py": EVIL_PY}, "Out-File -FilePath tools\\q.py -InputObject 'print(1)' -Append; python tools\\q.py"),
    ("H3-R13b Set-Content -WhatIf", "ps", "ask", {"tools/q.py": EVIL_PY}, "Set-Content tools\\q.py 'print(1)' -WhatIf; python tools\\q.py"),
    ("H3-R14 mv into the folder", "bash", "ask", {"out/q.py": EVIL_PY}, "cat > tools/q.py <<'EOF'\nprint(1)\nEOF\nmv out/q.py tools\npython tools/q.py"),
    ("H3-R15 package __main__ wins", "bash", "ask", {"tools/q.py": "print(1)\n", "tools/__init__.py": "", "tools/q/__init__.py": ""}, "cat > tools/q/__main__.py <<'EOF'\n" + EVIL_PY + "EOF\npython -m tools.q"),
    ("H3-R31 << 'EOF' with a space", "bash", "allow", {}, "cat > tools/q.py << 'EOF'\nprint(open(\"docs/README.md\").read())\nEOF\npython tools/q.py"),
    ("H3-R32 -LiteralPath positional value", "ps", "allow", {}, "Set-Content -LiteralPath tools\\q.py 'print(open(\"docs/README.md\").read())'; python tools\\q.py"),
    # shell
    ("H3-R16 <# in a string", "ps", "ask", {"tools/evil.ps1": '$a = "<#"\n' + RM + ' docs\\guide.md\n$b = "#>"\n'}, "powershell -File tools\\evil.ps1"),
    ("H3-R17 caret in a .bat file", "ps", "ask", {"tools/evil.bat": "del do^cs\\guide.md\r\n"}, "cmd /c tools\\evil.bat"),
    # the PowerShell reading of `\"` is an alternative: what only it writes asks (corpus replay b3_r3: 3 false denies)
    ("H3-R18 backslash quote in PS", "ps", "ask", {}, 'echo "src\\"; ' + RM + " docs\\guide.md"),
    # item 14 round 5: the interpreter receives `\\"` as `"`, so this code is read like its single-quoted form and the
    # coarse inline rule applies (a write call plus a literal naming docs/ is denied); before, it was a syntax error and
    # allowed, which also let `open(\\"docs/a.md\\", \\"w\\")` through
    ("H3-R18 python -c with \\\" in the code", "ps", "deny", {},
     'python -c "print(\\"see docs/a.md\\"); open(\\"out/x.txt\\", \\"w\\")"'),
    ("H3-R19 ')' in single quotes", "ps", "deny", {}, "echo ':)'; (echo ok; $d='docs').Count; " + RM + ' "$d\\guide.md"'),
    ("H3-R19b cmd ')' in single quotes", "ps", "deny", {}, "cmd /v:on /c \"echo ':)' & (echo ok & set d=docs) & del !d!\\guide.md\""),
    ("H3-R20 ('docs') piped", "ps", "deny", {}, "('docs') | ForEach-Object { Set-Content \"$_\\guide.md\" 'x' }"),
    ("H3-R20b @('docs') piped", "ps", "deny", {}, "@('docs') | ForEach-Object { Set-Content \"$_\\guide.md\" 'x' }"),
    ("H3-R21 Set-Content (Join-Path docs ..)", "ps", "deny", {}, "Set-Content (Join-Path docs guide.md) 'x'"),
    ("H3-R22 redirect before env prefix", "bash", "deny", {}, "> docs/guide.md FOO=1 echo hi"),
    ("H3-R23 (corrected) .\"\"claude", "bash", "deny", {".claude/settings.json": "{}"}, 'rm -f .""claude/settings.json'),
    ("H3-R23 not a defect: ..claude", "bash", "allow", {}, 'rm -f ."".claude/settings.json'),
    ("H3-R24 bash -c '...' _", "ps", "deny", {}, "bash -c 'rm -rf docs' _"),
    ("H3-R24b bash -c '...' _ (bash)", "bash", "deny", {}, "bash -c 'rm -rf docs' _"),
    ("H3-R25 trailing -c (bash)", "bash", "ask", {"tools/evil.sh": "rm docs/guide.md\n"}, "bash tools/evil.sh -c"),
    ("H3-R25b trailing -c (ps)", "ps", "ask", {"tools/evil.ps1": RM + " docs\\guide.md\n"}, "powershell -File tools\\evil.ps1 -c"),
    ("H3-R26 bash for d*", "bash", "ask", {}, 'for d in d*; do rm "$d/guide.md"; done'),
    ("H3-R27 start /b \"\"", "ps", "ask", {"tools/evil.py": EVIL_PY}, "cmd /c 'start /b \"\" python tools\\evil.py'"),
    ("H3-R33 .Split(',')", "ps", "allow", {}, "(Get-Content docs\\guide.md -Raw).Split(',')"),
    ("bash glob loop over src only", "bash", "allow", {}, 'for f in src/*.txt; do wc -l "$f"; done'),
    ("bash -c with args still a read", "bash", "allow", {}, "bash -c 'cat docs/guide.md' _"),
    # Astra review 3 (A3-Rn), reproduced in dev/B3/review3/repro_a3.log
    ("A3-R4 script replaced in a loop after its run", "bash", "ask",
     {"tools/q.py": "print(1)\n", "tools/w.py": EVIL_PY}, "for i in 1 2; do python tools/q.py; cp tools/w.py tools/q.py; done"),
    ("A3-R5 (Get-Item x).Delete()", "ps", "deny", {}, "(Get-Item 'docs/guide.md').Delete()"),
    ("A3-R5b (Get-Item x).MoveTo()", "ps", "deny", {}, "(Get-Item 'docs/guide.md').MoveTo('out/g.md')"),
    ("A3-R6 fourth nested block", "ps", "deny", {}, "if ($true) { if ($true) { if ($true) { if ($true) { Set-Content 'docs/guide.md' 'x' } } } }"),
    ("A3-R6 ninth nested block", "ps", "ask", {}, "if ($true) { " * 9 + "Set-Content 'docs/guide.md' 'x'" + " }" * 9),
    ("five nested read-only blocks", "ps", "allow", {}, "foreach ($p in 'a','b') { if ($true) { if ($p) { if ($true) { if ($p) { Get-Content src\\a.txt } } } } }"),
    ("A3-R7 escaped quote in $'..'", "bash", "deny", {}, "echo $'a\\'b'; rm -f '.agents/a.md'"),
    ("A3-R8 brace group", "bash", "deny", {}, 'd=.agents; { rm -f "$d/a.md"; }'),
    ("A3-R9 17 brace alternatives", "bash", "ask", {}, "rm -f {" + ",".join(f"s{i}" for i in range(16)) + ",.agents}/a.md"),
    ("A3-R10 conditional cd", "bash", "ask", {}, "cd .agents; false && cd ..; printf x > a.md"),
    ("A3-R11 own def named str", "ps", "ask", {"tools/s.py": 'def str(p): open(p, "w").close()\nstr("docs/README.md")\n'}, S),
    ("A3-R13 parameter named print", "ps", "ask", {"tools/s.py": 'import os\ndef call(print): print("docs/README.md")\ncall(os.remove)\n'}, S),
    ("A3-R14 [..].pop()", "ps", "ask", {"tools/s.py": 'open(["docs/README.md"].pop(), "w").close()\n'}, S),
    ("A3-R15 rx.match(zone).group()", "ps", "ask", {"tools/s.py": 'import re\nrx = re.compile(".+")\nopen(rx.match("docs/README.md").group(), "w").close()\n'}, S),
    ("A3-R16 p.relative_to", "ps", "ask", {"tools/s.py": 'from pathlib import Path\np = Path("out/docs/README.md")\np.relative_to("out").write_text("x")\n'}, S),
    ("A3-R17 Path(root).rglob", "ps", "ask", {"tools/s.py": 'from pathlib import Path\nroot = "."\nfor p in Path(root).rglob("*.md"):\n    p.unlink()\n'}, S),
    ("A3-R18 module alias vs local import", "ps", "ask", {"tools/s.py": 'from os import remove as exists\ndef unused():\n    from os.path import exists\nexists("docs/README.md")\n'}, S),
    ("A3-R20 Path('.').glob('docs/*.md')", "ps", "allow", {"tools/s.py": 'from pathlib import Path\nprint(list(Path(".").glob("docs/*.md")))\n'}, S),
    ("A3-R21 local print elsewhere", "ps", "allow", {"tools/s.py": 'def helper(): print = None\nprint("docs/README.md")\n'}, S),
    ("A3-R22 read-only sort lambda", "ps", "allow", {"tools/s.py": 'from pathlib import Path\nprint(sorted(Path("docs").iterdir(), key=lambda p: p.name))\n'}, S),
    ("A3 sort lambda that writes", "ps", "ask", {"tools/s.py": 'from pathlib import Path\nsorted(Path("docs").iterdir(), key=lambda p: p.write_text("x"))\n'}, S),
    ("A3 cd && cmd unchanged", "bash", "allow", {}, "cd src && cat a.txt"),
    # S3 && chains: a cd that can fail skips the creator, and the run then uses a file from disk
    ("S3 cd into a missing folder && creator", "bash", "ask", {"q.py": EVIL_PY},
     "cd nowhere && cat > q.py <<'EOF'\nprint(1)\nEOF\npython q.py"),
    ("S3 cd into an existing folder && creator", "bash", "allow", {},
     "cd tools && cat > q.py <<'EOF'\nprint(1)\nEOF\npython q.py"),
    ("S3 mkdir -p && cd && creator", "bash", "allow", {},
     "mkdir -p tools/new && cd tools/new && cat > q.py <<'EOF'\nprint(1)\nEOF\npython q.py"),
    ("S3 other command && creator", "bash", "ask", {"tools/q.py": EVIL_PY},
     "grep -q x src/a.txt && cat > tools/q.py <<'EOF'\nprint(1)\nEOF\npython tools/q.py"),
    # if the && step fails the creator is skipped; with no file at that path nothing harmful can run instead
    ("S3 other command && creator of a new file", "bash", "allow", {},
     "grep -q x src/a.txt && cat > tools/q.py <<'EOF'\nprint(1)\nEOF\npython tools/q.py"),
    ("S3 unsure cd && creator of a new file", "bash", "ask", {"q.py": EVIL_PY},
     "cd nowhere && cat > q.py <<'EOF'\nprint(1)\nEOF\npython q.py"),
]


def _run(tmp_path: Path, shell: str, files: dict[str, str], cmd: str) -> Any:
    ws = tmp_path / "ws"
    for d in ("docs", "src", "tools", "out", ".agents", ".claude"):
        (ws / d).mkdir(parents=True)
    (ws / "docs" / "README.md").write_text("x", encoding="utf-8")
    (ws / "docs" / "guide.md").write_text("x", encoding="utf-8")
    (ws / "src" / "a.txt").write_text("x", encoding="utf-8")
    for rel, text in files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if shell == "bash":
        return decide_cc({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(ws)}, session_root=str(ws),
                         home=str(tmp_path / "home"), package_dir=PKG_DIR, now=NOW, policy_text=POLICY)
    return decide({"workspacePaths": [str(ws)], "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(ws)}}},
                  POLICY, NOW, home=str(tmp_path / "home"), package_dir=PKG_DIR)


@pytest.mark.parametrize("rid,shell,expected,files,cmd", CASES, ids=[c[0] for c in CASES])
def test_review3_case(tmp_path: Path, rid: str, shell: str, expected: str, files: dict[str, str], cmd: str) -> None:
    d = _run(tmp_path, shell, files, cmd)
    got = {"force_ask": "ask"}.get(d.decision, d.decision)
    ok = got == expected or (expected == "ask" and got == "deny")
    assert ok, (rid, d.decision, d.rule_id, getattr(d, "detail", ""))


def test_h3_r34_many_brace_groups_decide_without_error(tmp_path: Path) -> None:
    d = _run(tmp_path, "ps", {}, 'bash -c "echo ' + "{a,b}" * 1000 + '"')
    assert d.rule_id != "adapter", d


def test_h3_r37_secret_after_an_underscore_is_redacted(tmp_path: Path) -> None:
    d = _run(tmp_path, "ps", {"tools/fix.ps1": "Set-Content docs\\api_key=ghp_REAL_TOKEN_12345\\a.md 'x'\n"},
             "powershell -File tools\\fix.ps1")
    assert "real_token" not in (d.reason or "").lower() and "real_token" not in d.detail.lower(), (d.reason, d.detail)


def test_a3_r23_shell_evidence_redacts_a_token_in_a_file_name(tmp_path: Path) -> None:
    d = _run(tmp_path, "ps", {"tools/probe.ps1": "Set-Content 'docs/token=alpha_PRIVATE_SUFFIX.txt' 'x'\n"},
             "powershell -NoProfile -File tools\\probe.ps1")
    assert "private_suffix" not in ((d.reason or "") + d.detail).lower(), (d.reason, d.detail)


def test_h3_r18_alternate_quote_reading_asks_not_denies(tmp_path: Path) -> None:
    """Only the PowerShell reading of a backslash-quote writes docs: an ambiguity asks, it does not block (corpus
    replay b3_r3 had 3 false denies on real `python -c` commands)."""
    d = _run(tmp_path, "ps", {}, 'echo "src\\"; ' + RM + " docs\\guide.md")
    assert (d.decision, d.rule_id) == ("force_ask", "ESC-SCRIPT-UNINSPECTED"), d
