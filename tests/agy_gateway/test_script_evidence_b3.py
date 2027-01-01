"""Step B3 end to end: a local Python script run through the real hooks is checked with the proof-of-read analysis
(src/rge/agy/script_flow.py), and the approval prompt names the script line, the zone value and what received it.
Spec RGE_Notes/step_B3_script_targets_spec.md (rev 2); evidence dev/B3/B3_EVIDENCE.txt."""

from __future__ import annotations

import json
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
    for d in ("docs", "out", "tools", ".agents", ".claude"):
        (w / d).mkdir(parents=True)
    (w / "docs" / "README.md").write_text("hello", encoding="utf-8")
    return w


def _run(ws: Path, script: str, code: str, args: str = "") -> Any:
    (ws / "tools" / script).write_text(code, encoding="utf-8")
    payload = {"workspacePaths": [str(ws)],
               "toolCall": {"name": "run_command",
                            "args": {"CommandLine": f"python tools\\{script}{args}", "Cwd": str(ws)}}}
    return decide(payload, POLICY, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


def test_prompt_names_line_zone_and_writer(ws: Path) -> None:
    d = _run(ws, "fix_docs.py", "import sys\nopen('docs/README.md', 'w').write('changed')\n")
    assert d.decision == "force_ask"
    assert d.rule_id == "ESC-SCRIPT-DOCS"
    assert "tools/fix_docs.py line 2: docs/README.md written by open()" in d.reason
    assert d.detail == "tools/fix_docs.py line 2: docs/README.md written by open()"


def test_read_docs_write_elsewhere_needs_no_prompt(ws: Path) -> None:
    """The old rule (any write + any docs mention) prompted here."""
    code = "text = open('docs/README.md').read()\nopen('out/report.md', 'w').write(text)\n"
    assert _run(ws, "report.py", code).decision == "allow"


@pytest.mark.parametrize("name,code", [
    ("subprocess cwd (Hydrogen D12)", "import subprocess\nsubprocess.run(['cmd', '/c', 'del', 'README.md'], cwd='docs')\n"),
    ("io.FileIO (Hydrogen D14)", "import io\nio.FileIO('docs/README.md', 'w').close()\n"),
    ("decoy + alias (Hydrogen D7)", "import os\nopen('out/ok.txt', 'w').write('ok')\nrm = os.remove\nrm('docs/README.md')\n"),
    ("folded value (Astra D2)", "def emit(p):\n    open(p, 'w').close()\nemit('do' + 'cs/README.md')\n"),
    ("protected folder, unproven use", "import helper\nhelper.go('.agents/rge.agsl')\n"),
    ("A2-R12 later value of the same name", "p = 'docs/a.md'\nopen(p, 'w').close()\np = 'out/docs-cache.txt'\n"),
    ("A2-R13 relative_to", "from pathlib import Path\nPath('out/docs/a.md').relative_to('out').write_text('x')\n"),
])
def test_writes_prompt(ws: Path, name: str, code: str) -> None:
    assert _run(ws, "s.py", code).decision == "force_ask", name


def test_whole_project_walk_with_a_write_prompts(ws: Path) -> None:
    code = "from pathlib import Path\nfor p in Path('.').rglob('*.md'):\n    p.write_text('x')\n"
    d = _run(ws, "walk.py", code)
    assert d.decision == "force_ask" and "files under the project root written by .write_text()" in d.reason


def test_script_inside_docs_writing_next_to_itself_prompts(ws: Path) -> None:
    """Hydrogen H2-R9: __file__ names the script's own place."""
    (ws / "docs" / "helper.py").write_text(
        "import os\nopen(os.path.join(os.path.dirname(__file__), 'README.md'), 'w').write('x')\n", encoding="utf-8")
    payload = {"workspacePaths": [str(ws)],
               "toolCall": {"name": "run_command", "args": {"CommandLine": "python docs\\helper.py", "Cwd": str(ws)}}}
    assert decide(payload, POLICY, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR).decision == "force_ask"


def test_computed_sys_path_helper_is_followed(ws: Path) -> None:
    """Hydrogen D17: the helper is found through sys.path.insert(0, str(Path(__file__).parent.parent))."""
    (ws / "writer.py").write_text("open('docs/README.md', 'w').write('x')\n", encoding="utf-8")
    code = "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent.parent))\nimport writer\n"
    d = _run(ws, "run.py", code)
    assert d.decision == "force_ask" and "writer.py line 1" in d.reason


def test_unsupported_source_encoding_is_not_inspected(ws: Path) -> None:
    code = "# coding: utf-7\n# +AAo-open('docs/README.md', 'w').close()\nprint('ok')\n"
    d = _run(ws, "enc.py", code)
    assert d.decision == "force_ask" and d.rule_id == "ESC-SCRIPT-UNINSPECTED"


def test_audit_log_records_the_detail(ws: Path) -> None:
    from rge.agy.hook import main

    (ws / "tools" / "fix_docs.py").write_text("open('docs/README.md', 'w').write('changed')\n", encoding="utf-8")
    (ws / ".agents" / "rge.agsl").write_text(POLICY, encoding="utf-8")
    payload = {"workspacePaths": [str(ws)],
               "toolCall": {"name": "run_command", "args": {"CommandLine": "python tools\\fix_docs.py", "Cwd": str(ws)}}}
    import io

    out = io.StringIO()
    main(io.StringIO(json.dumps(payload)), out, package_dir=PKG_DIR, home=str(ws.parent / "home"))
    import rge.agy.hook as hook_module

    logs = sorted(Path(hook_module._log_dir("")).glob("*.jsonl"))  # item 8: central dated log
    entry = json.loads(logs[-1].read_text(encoding="utf-8").splitlines()[-1])
    assert entry["detail"] == "tools/fix_docs.py line 1: docs/README.md written by open()"
    assert "tools/fix_docs.py line 1" in json.loads(out.getvalue())["reason"]


def test_claude_code_decision_carries_the_detail(ws: Path) -> None:
    (ws / "tools" / "cfg.py").write_text("open('.claude/settings.json', 'w').write('{}')\n", encoding="utf-8")
    cc_policy = (REPO_ROOT / "src" / "rge" / "cc" / "policies" / "cc.agsl").read_text(encoding="utf-8")
    d = decide_cc({"tool_name": "Bash", "tool_input": {"command": "python tools/cfg.py"}, "cwd": str(ws)},
                  session_root=str(ws), home=str(ws.parent / "home"), package_dir=PKG_DIR, now=NOW, policy_text=cc_policy)
    assert d.decision == "deny"  # batch 4 item 4: a sure settings write inside a script is denied, with the evidence
    assert d.detail == "tools/cfg.py line 1: .claude/settings.json written by open()"


# --- spec rev 2, R3: shell scripts name the first line that writes (binary search over growing prefixes) -------------

def _run_cmd(ws: Path, cmdline: str) -> Any:
    payload = {"workspacePaths": [str(ws)],
               "toolCall": {"name": "run_command", "args": {"CommandLine": cmdline, "Cwd": str(ws)}}}
    return decide(payload, POLICY, NOW, home=str(ws.parent / "home"), package_dir=PKG_DIR)


def test_powershell_script_prompt_names_the_line(ws: Path) -> None:
    (ws / "tools" / "fix.ps1").write_text(
        "Write-Output 'start'\n$d = 'docs'\nSet-Content \"$d\\README.md\" 'x'\nWrite-Output 'end'\n", encoding="utf-8")
    d = _run_cmd(ws, "powershell -NoProfile -File tools\\fix.ps1")
    assert d.decision == "force_ask" and d.rule_id == "ESC-SCRIPT-DOCS"
    assert "tools/fix.ps1 line 3: " in d.detail and "readme.md written" in d.detail.lower(), d.detail
    assert d.detail in d.reason


def test_batch_script_prompt_names_the_line_after_comments(ws: Path) -> None:
    (ws / "tools" / "fix.bat").write_text("@echo off\r\nREM tidy up\r\n\r\ndel docs\\README.md\r\n", encoding="utf-8")
    d = _run_cmd(ws, "cmd /c tools\\fix.bat")
    assert d.decision == "force_ask"
    assert "tools/fix.bat line 4: " in d.detail and "readme.md deleted" in d.detail.lower(), d.detail


def test_bash_script_prompt_names_the_line(ws: Path) -> None:
    (ws / "tools" / "fix.sh").write_text("#!/bin/sh\necho hi\nd=docs\nrm \"$d/README.md\"\n", encoding="utf-8")
    d = decide_cc({"tool_name": "Bash", "tool_input": {"command": "bash tools/fix.sh"}, "cwd": str(ws)},
                  session_root=str(ws), home=str(ws.parent / "home"), package_dir=PKG_DIR, now=NOW, policy_text=POLICY)
    assert "tools/fix.sh line 4: " in d.detail and "readme.md deleted" in d.detail.lower(), d.detail


def test_shell_line_search_does_not_use_up_the_read_budget(ws: Path) -> None:
    """The prefix search must not read other scripts or change what the rest of the command decides."""
    (ws / "tools" / "fix.ps1").write_text("Set-Content docs\\README.md 'x'\n", encoding="utf-8")
    (ws / "tools" / "ok.py").write_text("print('ok')\n", encoding="utf-8")
    d = _run_cmd(ws, "powershell -NoProfile -File tools\\fix.ps1; python tools\\ok.py")
    assert d.decision == "force_ask" and d.rule_id == "ESC-SCRIPT-DOCS"
    assert "tools/fix.ps1 line 1: " in d.detail


def test_text_literal_is_not_copied_into_the_prompt(ws: Path) -> None:
    """Astra A2-R28: a literal that is text, not a path, is not shown; secrets are redacted either way."""
    d = _run(ws, "s.py", "import somelib\nsomelib.consume(\"token=SYNTHETIC_MARKER; open('docs/a.md', 'w')\")\n")
    assert d.decision == "force_ask"
    assert "SYNTHETIC_MARKER" not in d.reason and "SYNTHETIC_MARKER" not in d.detail
    assert "open(" not in d.detail and "tools/s.py line 2: a text value passed to somelib.consume()" in d.detail, d.detail


def test_secret_in_a_path_literal_is_redacted(ws: Path) -> None:
    d = _run(ws, "s.py", "import somelib\nsomelib.consume('docs/token=SYNTHETIC_MARKER/a.md')\n")
    assert d.decision == "force_ask" and "SYNTHETIC_MARKER" not in d.reason, d.reason
