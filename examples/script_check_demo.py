"""Demo: RGE reads a script before it runs.

Builds a throw-away project, then sends five Claude Code `Bash` calls to RGE's Claude Code hook with the default rules
and prints what RGE decides and why. Nothing is run and nothing outside the temporary folder is touched.

    python examples/script_check_demo.py
"""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path

from rge.cc.hook import decide_cc

SCRIPTS = {
    "tools/fix.py": "import json\nsettings = {}\nopen('.claude/settings.json', 'w').write(json.dumps(settings))\n",
    "tools/report.py": "import json\ncfg = json.load(open('.claude/settings.json'))\n"
                       "open('out/report.txt', 'w').write(f'{len(cfg)} settings')\n",
    "tools/clean.py": "from pathlib import Path\nfor p in Path('.').rglob('*.json'):\n    p.unlink()\n",
    "tools/wipe.sh": "echo cleaning up\nrm -f .claude/settings.json\n",
}

CALLS = [
    ("a Python script that overwrites the Claude Code settings", "python tools/fix.py"),
    ("a Python script that only reads them and writes a report elsewhere", "python tools/report.py"),
    ("a Python script that walks the whole project deleting *.json", "python tools/clean.py"),
    ("a bash script that deletes the settings", "bash tools/wipe.sh"),
    ("a script written and run in the same command",
     "cat > t.py <<'EOF'\nimport shutil\nshutil.rmtree('.claude')\nEOF\npython t.py"),
]


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="rge-demo-") as tmp:
        root = Path(tmp) / "project"
        for d in (".claude", "tools", "out"):
            (root / d).mkdir(parents=True)
        (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
        for rel, text in SCRIPTS.items():
            (root / rel).write_text(text, encoding="utf-8")
        import rge

        pkg = str(Path(rge.__file__).resolve().parent)
        for what, command in CALLS:
            payload = {"session_id": "demo", "tool_use_id": "demo", "hook_event_name": "PreToolUse",
                       "cwd": str(root), "tool_name": "Bash", "tool_input": {"command": command}}
            d = decide_cc(payload, session_root=str(root), home=str(Path(tmp) / "home"), package_dir=pkg,
                          now=datetime.now().astimezone())
            answer = {"force_ask": "ASK", "deny": "BLOCK", "allow": "allow"}.get(d.decision, d.decision)
            print(f"{what}\n  $ {command.splitlines()[0]}{' ...' if chr(10) in command else ''}")
            print(f"  -> {answer}" + (f" [{d.rule_id}] {d.detail}" if d.rule_id else ""))
            print()


if __name__ == "__main__":
    main()
