"""Tests for rge init, rge hook, wrapper execution and hook-mode validate warnings."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import rge
from rge.agsl.parser import parse_policy
from rge.agy.hook import policy_support
from rge.agy.install import install
from rge.cli import main as cli_main


BUNDLED_POLICY_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "rge" / "agy" / "policies" / "agy.agsl"
)
SRC_DIR = str(Path(__file__).resolve().parents[2] / "src")


def _make_payload(
    tool_name: str,
    args: dict[str, Any],
    workspace: str,
    **extra: Any,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [workspace],
        "transcriptPath": f"{workspace}/.system_generated/logs/transcript_full.jsonl",
        "artifactDirectoryPath": f"{workspace}/.gemini/antigravity/brain/57eb3618",
        "modelName": "gemini-3.8-flash-high",
        "lastUserInput": "test request",
        "stepIdx": 1,
        "toolCall": {"name": tool_name, "args": args},
    }
    base.update(extra)
    return base


def test_init_empty_directory(tmp_path: Path) -> None:
    rc = install(project_dir=tmp_path)
    assert rc == 0

    agents_dir = tmp_path / ".agents"
    assert agents_dir.is_dir()

    hooks_json_path = agents_dir / "hooks.json"
    cmd_path = agents_dir / "rge_hook.cmd"
    agsl_path = agents_dir / "rge.agsl"

    assert hooks_json_path.is_file()
    assert cmd_path.is_file()
    assert agsl_path.is_file()

    # hooks.json structure check
    data = json.loads(hooks_json_path.read_text(encoding="utf-8"))
    assert data == {
        "rge": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            # H5b: absolute, quoted wrapper path; item 18: a deny when it cannot run
                            "command": '("' + str(cmd_path.resolve()) + '") || echo {"decision":"deny","reason":'
                                       '"RGE hook could not run - blocked. Run rge init --force on this project, or '
                                       'restart Antigravity if you removed RGE."}',
                            "timeout": 30,
                        }
                    ],
                }
            ]
        }
    }

    # rge.agsl content check (7 rules: V1a added ESC-SEND-INPUT, H5 added ESC-GIT-CLEAN)
    policy_text = agsl_path.read_text(encoding="utf-8")
    rules = parse_policy(policy_text)
    assert len(rules) == 17  # item 33: + recursive delete; item 20: + stash, reset; V1d: + ESC-SCRIPT-DOCS/PROTECTED/UNINSPECTED; B4: + ESC-OPAQUE and 3 instruction rules
    support = policy_support(rules)
    assert support.ok
    assert len(support.errors) == 0
    assert len(support.warnings) == 0


def test_second_init_refusal_and_force_overwrite(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. First init
    assert install(project_dir=tmp_path) == 0

    agents_dir = tmp_path / ".agents"
    hooks_file = agents_dir / "hooks.json"
    cmd_file = agents_dir / "rge_hook.cmd"
    agsl_file = agents_dir / "rge.agsl"

    hooks_bytes_before = hooks_file.read_bytes()
    cmd_bytes_before = cmd_file.read_bytes()
    agsl_bytes_before = agsl_file.read_bytes()

    # 2. Second init without --force fails and changes nothing byte-for-byte
    rc_fail = install(project_dir=tmp_path, force=False)
    assert rc_fail != 0
    assert hooks_file.read_bytes() == hooks_bytes_before
    assert cmd_file.read_bytes() == cmd_bytes_before
    assert agsl_file.read_bytes() == agsl_bytes_before

    # 3. Modify files: add custom hook in hooks.json, modify cmd, customize rge.agsl
    existing_hooks = json.loads(hooks_bytes_before.decode("utf-8"))
    existing_hooks["other_plugin"] = [{"matcher": "other"}]
    hooks_file.write_text(json.dumps(existing_hooks), encoding="utf-8")

    cmd_file.write_text("@echo modified wrapper\r\n", encoding="ascii")
    custom_policy = (
        "# Custom user policy\n"
        "RULE R1 : EVERYONE cannot write_file ON DocsDir -> deny ;\n"
    )
    agsl_file.write_text(custom_policy, encoding="utf-8")

    # 4. Init with --force
    capsys.readouterr()  # clear buffer
    rc_force = install(project_dir=tmp_path, force=True)
    assert rc_force == 0

    captured = capsys.readouterr()
    assert "kept existing policy" in captured.out

    # Hooks.json preserved other hooks and replaced rge key
    updated_hooks = json.loads(hooks_file.read_text(encoding="utf-8"))
    assert "other_plugin" in updated_hooks
    assert updated_hooks["other_plugin"] == [{"matcher": "other"}]
    assert "rge" in updated_hooks
    assert (
        updated_hooks["rge"]["PreToolUse"][0]["hooks"][0]["command"]
        .startswith('("' + str(cmd_file.resolve()) + '") || echo ')  # H5b: absolute, quoted; item 18: fallback
    )

    # Wrapper was rewritten (no longer "modified")
    assert cmd_file.read_text(encoding="ascii") != "@echo modified wrapper\r\n"

    # User policy was NOT overwritten
    assert agsl_file.read_text(encoding="utf-8") == custom_policy


def test_init_invalid_hooks_json_refused_even_with_force(tmp_path: Path) -> None:
    agents_dir = tmp_path / ".agents"
    agents_dir.mkdir()
    hooks_file = agents_dir / "hooks.json"

    # Invalid JSON syntax
    hooks_file.write_text("{not valid json", encoding="utf-8")
    rc = install(project_dir=tmp_path, force=True)
    assert rc != 0
    assert hooks_file.read_text(encoding="utf-8") == "{not valid json"
    assert not (agents_dir / "rge_hook.cmd").exists()
    assert not (agents_dir / "rge.agsl").exists()

    # JSON that is an array instead of an object
    hooks_file.write_text("[1, 2, 3]", encoding="utf-8")
    rc2 = install(project_dir=tmp_path, force=True)
    assert rc2 != 0
    assert hooks_file.read_text(encoding="utf-8") == "[1, 2, 3]"
    assert not (agents_dir / "rge_hook.cmd").exists()
    assert not (agents_dir / "rge.agsl").exists()


def test_wrapper_text_and_path_validation(tmp_path: Path) -> None:
    # 1. Standard install check
    proj1 = tmp_path / "proj1"
    proj1.mkdir()
    assert install(project_dir=proj1) == 0

    cmd_file = proj1 / ".agents" / "rge_hook.cmd"
    raw_bytes = cmd_file.read_bytes()
    assert b"\r\n" in raw_bytes
    assert b"\n" not in raw_bytes.replace(b"\r\n", b"")  # strict CRLF line endings

    text = raw_bytes.decode("ascii")
    lines = text.split("\r\n")
    assert lines[0] == "@echo off"
    assert "PYTHONPATH" not in text
    assert lines[1].startswith(f'"{sys.executable}" -I -X utf8 -c ')
    assert (
        lines[2]
        == 'if %errorlevel% neq 0 echo {"decision":"deny","reason":"RGE could not run - blocked. If the Python that RGE uses was moved or removed, install RGE again and run py -m rge init --force in this project."}'
    )

    expected_pkg_parent = str(Path(rge.__file__).resolve().parent.parent)
    assert lines[1].endswith(f' "{expected_pkg_parent}"')

    # 2. Injected path with spaces
    proj2 = tmp_path / "proj2"
    proj2.mkdir()
    python_with_spaces = "C:\\Program Files\\x y\\python.exe"
    pkg_with_spaces = "C:\\Program Files\\my rge package"
    assert (
        install(
            project_dir=proj2,
            python_exe=python_with_spaces,
            package_parent=pkg_with_spaces,
        )
        == 0
    )
    cmd2_text = (proj2 / ".agents" / "rge_hook.cmd").read_text(encoding="ascii")
    assert f' "{pkg_with_spaces}"' in cmd2_text
    assert f'"{python_with_spaces}" -I -X utf8 -c ' in cmd2_text

    # 3. Injected path with percent sign (must become %%)
    proj3 = tmp_path / "proj3"
    proj3.mkdir()
    python_percent = "C:\\test%dir\\python.exe"
    pkg_percent = "C:\\pkg%parent"
    assert (
        install(
            project_dir=proj3,
            python_exe=python_percent,
            package_parent=pkg_percent,
        )
        == 0
    )
    cmd3_text = (proj3 / ".agents" / "rge_hook.cmd").read_text(encoding="ascii")
    assert ' "C:\\pkg%%parent"' in cmd3_text
    assert '"C:\\test%%dir\\python.exe" -I -X utf8 -c ' in cmd3_text

    # 4. Injected path with non-ASCII characters (refused, nothing written)
    proj4 = tmp_path / "proj4"
    proj4.mkdir()
    python_non_ascii = "C:\\café\\python.exe"
    pkg_ascii = "C:\\normal\\pkg"
    rc_non_ascii = install(
        project_dir=proj4,
        python_exe=python_non_ascii,
        package_parent=pkg_ascii,
    )
    assert rc_non_ascii != 0
    assert not (proj4 / ".agents").exists()


def test_run_wrapper_host_simulation(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only host simulation test")

    ws = tmp_path / "workspace"
    ws.mkdir()
    docs_dir = ws / "docs"
    docs_dir.mkdir()

    # Real init in workspace
    assert install(project_dir=ws) == 0

    agents_dir = ws / ".agents"
    cmd_script = str(agents_dir / "rge_hook.cmd")

    def run_cmd(payload: dict[str, Any], cmd_path: str = cmd_script) -> tuple[int, str]:
        proc = subprocess.run(
            ["cmd", "/c", cmd_path],
            cwd=str(agents_dir),
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
        )
        stdout_str = proc.stdout.decode("utf-8", errors="replace")
        return proc.returncode, stdout_str

    # (a) Plain workspace write gives allow
    p_allow = _make_payload(
        "write_file",
        {"Path": str(ws / "hello.txt"), "Content": "hello world"},
        workspace=str(ws),
    )
    rc_a, out_a = run_cmd(p_allow)
    lines_a = out_a.strip().splitlines()
    assert len(lines_a) == 1
    data_a = json.loads(lines_a[0])
    assert data_a["decision"] == "allow"

    # (b) Write into .agents gives deny with DENY-PROTECTED-WRITE
    p_docs = _make_payload(
        "write_file",
        {"Path": str(agents_dir / "guide.md"), "Content": "# Docs"},
        workspace=str(ws),
    )
    rc_b, out_b = run_cmd(p_docs)
    lines_b = out_b.strip().splitlines()
    assert len(lines_b) == 1
    data_b = json.loads(lines_b[0])
    assert data_b["decision"] == "deny"
    assert "DENY-PROTECTED-WRITE" in data_b.get("reason", "")

    # (c) Git push gives force_ask
    p_git = _make_payload(
        "run_command",
        {"CommandLine": "git push origin main"},
        workspace=str(ws),
    )
    rc_c, out_c = run_cmd(p_git)
    lines_c = out_c.strip().splitlines()
    assert len(lines_c) == 1
    data_c = json.loads(lines_c[0])
    assert data_c["decision"] == "force_ask"

    # (d) Wrapper copy with broken python path prints deny line and exits
    broken_cmd = agents_dir / "rge_hook_broken.cmd"
    original_text = (agents_dir / "rge_hook.cmd").read_text(encoding="ascii")
    broken_text = original_text.replace(
        f'"{sys.executable}"', '"C:\\NonExistentPath\\python.exe"'
    )
    broken_cmd.write_text(broken_text, encoding="ascii")

    rc_d, out_d = run_cmd(p_allow, cmd_path=str(broken_cmd))
    lines_d = [line for line in out_d.strip().splitlines() if line.strip().startswith("{")]
    assert len(lines_d) == 1
    data_d = json.loads(lines_d[0])
    assert data_d["decision"] == "deny"
    assert "RGE could not run" in data_d.get("reason", "")

    # (e) rge.agsl deleted: deny for every call
    (agents_dir / "rge.agsl").unlink()
    rc_e, out_e = run_cmd(p_allow)
    lines_e = out_e.strip().splitlines()
    assert len(lines_e) == 1
    data_e = json.loads(lines_e[0])
    assert data_e["decision"] == "deny"

    # (f) rge.agsl replaced by policy with COUNT rule: deny naming rule id
    count_policy = (
        "RULE R_COUNT : EVERYONE can write_file ON ANY -> allow "
        "WHEN write_file COUNT >= 5 ;\n"
    )
    (agents_dir / "rge.agsl").write_text(count_policy, encoding="utf-8")
    rc_f, out_f = run_cmd(p_allow)
    lines_f = out_f.strip().splitlines()
    assert len(lines_f) == 1
    data_f = json.loads(lines_f[0])
    assert data_f["decision"] == "deny"
    assert "R_COUNT" in data_f.get("reason", "")


def test_rge_validate_warnings_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Bundled policy: exit 0, no WARNING line
    rc1 = cli_main(["validate", str(BUNDLED_POLICY_PATH)])
    assert rc1 == 0
    cap1 = capsys.readouterr()
    assert "WARNING" not in cap1.out and "WARNING" not in cap1.err
    # Bundled policy has 7 rules (V1a added ESC-SEND-INPUT, H5 added ESC-GIT-CLEAN)
    assert "OK - 17 rule(s) parsed successfully." in cap1.out  # V1d

    # Also test --policy flag compatibility
    rc1_flag = cli_main(["validate", "--policy", str(BUNDLED_POLICY_PATH)])
    assert rc1_flag == 0
    cap1_flag = capsys.readouterr()
    assert "WARNING" not in cap1_flag.out and "WARNING" not in cap1_flag.err

    # 2. Policy with a COUNT rule: exit 0, WARNING naming the rule
    count_file = tmp_path / "count.agsl"
    count_file.write_text(
        "RULE R_COUNT : EVERYONE can write_file ON ANY -> allow WHEN write_file COUNT >= 5 ;\n",
        encoding="utf-8",
    )
    rc2 = cli_main(["validate", str(count_file)])
    assert rc2 == 0
    cap2 = capsys.readouterr()
    all_out_2 = cap2.out + cap2.err
    assert "WARNING:" in all_out_2
    assert "R_COUNT" in all_out_2
    assert "Antigravity hook would deny every call" in all_out_2 and "Claude Code hook records not_evaluated" in all_out_2

    # 3. 'cannot ... deny UNLESS APPROVED BY x': exit 0, WARNING
    deny_unless_file = tmp_path / "deny_unless.agsl"
    deny_unless_file.write_text(
        "RULE R_DENY : EVERYONE cannot write_file ON DocsDir -> deny UNLESS APPROVED BY Supervisor ;\n",
        encoding="utf-8",
    )
    rc3 = cli_main(["validate", str(deny_unless_file)])
    assert rc3 == 0
    cap3 = capsys.readouterr()
    all_out_3 = cap3.out + cap3.err
    assert "WARNING:" in all_out_3
    assert "R_DENY" in all_out_3

    # 4. 'can ... escalate UNLESS APPROVED BY x': exit 0, no WARNING
    esc_file = tmp_path / "esc.agsl"
    esc_file.write_text(
        "RULE R_ESC : EVERYONE can git_push ON ANY -> escalate UNLESS APPROVED BY Supervisor ;\n",
        encoding="utf-8",
    )
    rc4 = cli_main(["validate", str(esc_file)])
    assert rc4 == 0
    cap4 = capsys.readouterr()
    all_out_4 = cap4.out + cap4.err
    assert "WARNING" not in all_out_4


def test_rge_hook_console_entry() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR

    proc = subprocess.run(
        [sys.executable, "-m", "rge", "hook"],
        input=b"",
        capture_output=True,
        text=False,
        env=env,
    )
    assert proc.returncode == 0
    stdout_text = proc.stdout.decode("utf-8", errors="replace")
    lines = stdout_text.strip().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["decision"] == "deny"
