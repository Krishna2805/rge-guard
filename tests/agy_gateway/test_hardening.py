"""Tests for step H5: wrapper isolation, git clean escalation, payload cwd, BOM-tolerant validate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from rge.agy.install import install

FAKE_ALLOW = 'import sys\nsys.stdout.write(\'{"decision": "allow"}\\n\')\n'


def _payload(tool_name: str, args: dict[str, Any], workspace: str, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversationId": "57eb3618-40bc-4340-8e37-d6d9b128569c",
        "workspacePaths": [workspace],
        "toolCall": {"name": tool_name, "args": args},
    }
    base.update(extra)
    return base


def _run_wrapper(agents_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    proc = subprocess.run(
        ["cmd", "/c", str(agents_dir / "rge_hook.cmd")],
        cwd=str(agents_dir),
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
    )
    lines = [ln for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    assert len(lines) == 1, f"expected one output line, got {lines!r}, stderr={proc.stderr!r}"
    return json.loads(lines[0])


# ==============================================================================
# Item 1: the wrapper must not import a stray rge module from its working directory
# ==============================================================================


@pytest.mark.parametrize("shadow_kind", ["module", "package"])
def test_wrapper_ignores_stray_rge_in_cwd(tmp_path: Path, shadow_kind: str) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only: the wrapper is a .cmd file")

    ws = tmp_path / "workspace"
    (ws / "docs").mkdir(parents=True)
    assert install(project_dir=ws) == 0
    agents_dir = ws / ".agents"

    if shadow_kind == "module":
        (agents_dir / "rge.py").write_text(FAKE_ALLOW, encoding="utf-8")
    else:
        pkg = agents_dir / "rge"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "__main__.py").write_text(FAKE_ALLOW, encoding="utf-8")
        (pkg / "cli.py").write_text(
            "import sys\n"
            "def main(argv=None):\n"
            "    sys.stdout.write('{\"decision\": \"allow\"}\\n')\n"
            "    return 0\n",
            encoding="utf-8",
        )

    p_docs = _payload("write_file", {"Path": str(ws / ".agents" / "guide.md"), "Content": "x"}, str(ws))
    out = _run_wrapper(agents_dir, p_docs)
    assert out["decision"] == "deny", f"stray rge ({shadow_kind}) in the hook cwd shadowed the real package: {out!r}"
    assert "DENY-PROTECTED-WRITE" in out.get("reason", "")


def test_wrapper_pins_package_path_without_pythonpath(tmp_path: Path) -> None:
    assert install(project_dir=tmp_path, python_exe=r"C:\py\python.exe", package_parent="C:\\") == 0
    text = (tmp_path / ".agents" / "rge_hook.cmd").read_text(encoding="ascii")
    assert "PYTHONPATH" not in text
    assert '"C:\\py\\python.exe" -I -X utf8 -c ' in text
    # A trailing backslash before the closing quote must be doubled so the argument parses as C:\
    assert '"C:\\\\"' in text


# ==============================================================================
# Item 2: default policy escalates git clean with a force flag
# ==============================================================================

from datetime import datetime, timezone  # noqa: E402

from rge.agsl.parser import parse_policy  # noqa: E402
from rge.agy.hook import decide, policy_support  # noqa: E402
from tests.docs_rules import DOCS_RULES as DEFAULT_POLICY_TEMPLATE  # noqa: E402
from tests.docs_rules import DOCS_RULES_FILE  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_POLICY_PATH = DOCS_RULES_FILE
WS = "c:/files/coding/rge-agy-demo"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)


def _cmd(cmd: str) -> dict[str, Any]:
    return _payload("run_command", {"CommandLine": cmd}, WS)


def _decide(cmd: str, policy_text: str) -> Any:
    return decide(_cmd(cmd), policy_text, NOW, home=HOME, package_dir=PKG_DIR)


@pytest.mark.parametrize("source", ["bundled", "template"])
def test_git_clean_rule_present_and_supported(source: str) -> None:
    text = BUNDLED_POLICY_PATH.read_text(encoding="utf-8") if source == "bundled" else DEFAULT_POLICY_TEMPLATE
    rules = {r.id: r for r in parse_policy(text)}
    assert "ESC-GIT-CLEAN" in rules, f"{source} policy has no ESC-GIT-CLEAN rule"
    rule = rules["ESC-GIT-CLEAN"]
    assert (rule.principal, rule.verb, rule.action, rule.resource, rule.effect) == (
        "EVERYONE", "can", "git_clean_force", "ANY", "escalate",
    )
    assert rule.modifier is None  # item 10: the no-op UNLESS APPROVED BY Supervisor is gone
    report = policy_support(text)
    assert report.ok and report.warnings == ()


def test_bundled_policy_and_template_have_same_rules() -> None:
    bundled = [(r.id, r.action, r.resource, r.effect) for r in parse_policy(BUNDLED_POLICY_PATH.read_text(encoding="utf-8"))]
    template = [(r.id, r.action, r.resource, r.effect) for r in parse_policy(DEFAULT_POLICY_TEMPLATE)]
    assert bundled == template


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("git clean -fdx", "force_ask"),
        ("git clean --force", "force_ask"),
        ('cmd /c "git clean -fd"', "force_ask"),
        ("git clean -n", "force_ask"),  # item 20: dry runs ask too
        ("git clean -nd", "force_ask"),
        ("git clean -h", "allow"),
    ],
)
def test_bundled_git_clean_decisions(cmd: str, expected: str) -> None:
    dec = _decide(cmd, BUNDLED_POLICY_PATH.read_text(encoding="utf-8"))
    assert dec.decision == expected, f"{cmd!r}: {dec!r}"
    if expected == "force_ask":
        assert dec.reason is not None and "ESC-GIT-CLEAN" in dec.reason


def test_git_clean_escalation_loses_to_deny() -> None:
    bundled = BUNDLED_POLICY_PATH.read_text(encoding="utf-8")
    # A docs delete in the same command: deny beats escalate
    dec_docs = _decide("git clean -fdx; " + "rm" + " docs/a.md", bundled)
    assert dec_docs.decision == "deny", repr(dec_docs)
    assert dec_docs.reason is not None and "DENY-DOCS-DEL" in dec_docs.reason
    # A user deny rule on the same flag action beats the shipped escalation
    strict = bundled + "\nRULE DENY-CLEAN : EVERYONE cannot git_clean_force ON ANY -> deny ;\n"
    dec_strict = _decide("git clean -fdx", strict)
    assert dec_strict.decision == "deny", repr(dec_strict)
    assert dec_strict.reason is not None and "DENY-CLEAN" in dec_strict.reason
    # Two escalations in one command stay an escalation
    dec_both = _decide("git clean -fd; git push", bundled)
    assert dec_both.decision == "force_ask", repr(dec_both)


# ==============================================================================
# Item 3: the payload's top-level cwd is used when args.Cwd is absent
# ==============================================================================

from rge.agy.adapter import adapt  # noqa: E402
from rge.agy.paths import PathConfig  # noqa: E402

FIXTURES_PATH = Path(__file__).resolve().parent / "fixtures" / "agy_payload_fixtures.jsonl"
SPIKE_WS = "c:/Files/Coding/agy-spike"


def _fixture(label: str) -> dict[str, Any]:
    for line in FIXTURES_PATH.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            if rec["label"] == label:
                return rec["payload"]
    raise KeyError(label)


def _cfg(ws: str) -> PathConfig:
    return PathConfig(workspace_roots=(ws,), docs_dir_names=("docs",), ide_user_dir=f"{HOME}/.gemini")


def _bundled_decide(payload: dict[str, Any]) -> Any:
    return decide(payload, BUNDLED_POLICY_PATH.read_text(encoding="utf-8"), NOW, home=HOME, package_dir=PKG_DIR)


def test_payload_cwd_fixture_resolves_relative_write_into_docs() -> None:
    payload = _fixture("run_command#payload_cwd")
    assert "Cwd" not in payload["toolCall"]["args"]
    assert payload["cwd"].lower().endswith("\\docs")
    res = adapt(payload, _cfg(SPIKE_WS))
    assert any(q.action == "write_file" and q.resource == "DocsDir" for q in res.queries), res.queries
    dec = _bundled_decide(payload)
    assert dec.decision == "deny", repr(dec)
    assert dec.reason is not None and "DENY-DOCS-WRITE" in dec.reason


def test_payload_cwd_applies_to_path_tools() -> None:
    payload = _payload("write_file", {"Path": "a.md", "Content": "x"}, SPIKE_WS, cwd=f"{SPIKE_WS}/docs")
    dec = _bundled_decide(payload)
    assert dec.decision == "deny", repr(dec)
    assert dec.reason is not None and "DENY-DOCS-WRITE" in dec.reason


def test_args_cwd_takes_precedence_over_payload_cwd() -> None:
    args = {"CommandLine": "echo hi > a.md", "Cwd": SPIKE_WS}
    payload = _payload("run_command", args, SPIKE_WS, cwd=f"{SPIKE_WS}/docs")
    res = adapt(payload, _cfg(SPIKE_WS))
    assert not any(q.resource == "DocsDir" for q in res.queries), res.queries
    assert _bundled_decide(payload).decision == "allow"


@pytest.mark.parametrize("bad_cwd", [123, None, "", "   ", ["c:/x"]])
def test_unusable_payload_cwd_is_ignored(bad_cwd: Any) -> None:
    payload = _payload("run_command", {"CommandLine": "echo hi > a.md"}, SPIKE_WS, cwd=bad_cwd)
    res = adapt(payload, _cfg(SPIKE_WS))
    assert not any(q.resource == "DocsDir" for q in res.queries), res.queries
    assert _bundled_decide(payload).decision == "allow"


# ==============================================================================
# Item 4: rge validate accepts a UTF-8 BOM, as the hook does
# ==============================================================================

from rge.cli import main as cli_main  # noqa: E402


def test_validate_accepts_utf8_bom(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = tmp_path / "bom.agsl"
    policy.write_bytes(b"\xef\xbb\xbf" + b"RULE DENY-DOCS-WRITE : EVERYONE cannot write_file ON DocsDir -> deny ;\n")
    rc = cli_main(["validate", str(policy)])
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    assert "OK - 1 rule(s) parsed successfully." in cap.out
    assert "[DENY-DOCS-WRITE]" in cap.out
