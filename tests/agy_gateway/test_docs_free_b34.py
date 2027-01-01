"""Item 34: docs/ is free by default on Antigravity and README.md asks as an example rule; a rule on a file works in the spelling
the user knows; each setup command says when the other host is not covered."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agsl.parser import parse_policy
from rge.agy.hook import decide, policy_support
from rge.agy.install import DEFAULT_POLICY_TEMPLATE, install
from rge.cc.hook import decide_cc
from rge.cc.install import install as cc_install

PKG = str(Path(__file__).resolve().parents[2] / "src" / "rge")
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
OWN = "RULE MINE-W : EVERYONE can write_file ON {f} -> escalate ;\nRULE MINE-D : EVERYONE can delete_file ON {f} -> escalate ;\n"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    p = tmp_path / "p"
    for d in ("docs", "src", "sub"):
        (p / d).mkdir(parents=True)
    for f in ("README.md", "CHANGELOG.md", "docs/README.md", "docs/a.md", "sub/README.md", "src/App.tsx"):
        (p / f).write_text("x", encoding="utf-8")
    return p


def agy(root: Path, command: str, policy: str = DEFAULT_POLICY_TEMPLATE) -> Any:
    return decide({"workspacePaths": [str(root)], "toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(root)}}},
                  policy, NOW, home=str(root.parent / "home"), package_dir=PKG)


def edit(root: Path, name: str, policy: str = DEFAULT_POLICY_TEMPLATE) -> Any:
    return decide({"workspacePaths": [str(root)], "toolCall": {"name": "write_to_file", "args": {"TargetFile": str(root / name), "CodeContent": "y"}}},
                  policy, NOW, home=str(root.parent / "home"), package_dir=PKG)


@pytest.mark.parametrize("name", ["docs/a.md", "docs/README.md", "docs/new/b.md", "sub/README.md", "src/App.tsx", "CHANGELOG.md"])
def test_docs_and_other_files_are_free(root: Path, name: str) -> None:
    assert edit(root, name).decision == "allow"


@pytest.mark.parametrize("command", ["Set-Content docs/a.md y", "Remove-Item docs/a.md", "'x' >> docs/a.md", "cd docs; npm run build", "node build.js docs/a.md", "python w.py", "Copy-Item src/App.tsx docs/"])
def test_docs_are_free_in_the_shell_and_in_scripts(root: Path, command: str) -> None:
    (root / "w.py").write_text("open('docs/a.md', 'w').write('x')\n", encoding="utf-8")
    assert agy(root, command).decision == "allow", command


def test_changing_the_readme_asks(root: Path) -> None:
    d = edit(root, "README.md")
    assert d.decision == "force_ask" and d.rule_id == "ESC-README-WRITE" and "readme.md" in d.reason.lower()
    for command in ("Set-Content README.md y", "'x' >> .\\README.md", "Remove-Item README.md", "Move-Item README.md old.md", "Copy-Item docs/a.md README.md"):
        assert agy(root, command).decision == "force_ask", command
    for command in ("Get-Content README.md", "git add README.md", "Select-String x README.md"):
        assert agy(root, command).decision == "allow", command


@pytest.mark.parametrize("name", ["CHANGELOG.md", "changelog.md", "docs/README.md", "src/App.tsx", "src"])
def test_the_example_works_for_another_file_as_the_user_writes_it(root: Path, name: str) -> None:
    policy = DEFAULT_POLICY_TEMPLATE + OWN.format(f=name)
    assert policy_support(policy).warnings == ()
    target = "src/App.tsx" if name == "src" else name
    assert edit(root, target, policy).rule_id == "MINE-W"
    assert agy(root, f"Remove-Item {target}", policy).rule_id == "MINE-D"


def test_claude_code_reads_the_same_spelling(root: Path) -> None:
    from rge.cc.hook import BUNDLED_POLICY
    policy = BUNDLED_POLICY.read_text(encoding="utf-8") + OWN.format(f="CHANGELOG.md")
    d = decide_cc({"cwd": str(root), "tool_name": "Write", "tool_input": {"file_path": str(root / "CHANGELOG.md"), "content": "x"}}, session_root=str(root),
                  home=str(root.parent / "home"), package_dir=PKG, now=NOW, policy_text=policy)
    assert (d.decision, d.rule_id) == ("force_ask", "MINE-W")


def test_a_class_name_in_the_wrong_spelling_warns() -> None:
    assert not policy_support("RULE X : EVERYONE cannot write_file ON DocsDir -> deny ;").warnings
    for name in ("Docsdir", "docsdir", "PROTECTED", "Any"):
        w = policy_support(f"RULE X : EVERYONE cannot write_file ON {name} -> deny ;").warnings
        assert len(w) == 1 and name in w[0] and "write it as" in w[0], (name, w)


def test_the_example_may_be_replaced_without_a_complaint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    f = tmp_path / ".agents" / "rge.agsl"
    f.parent.mkdir()
    f.write_text(DEFAULT_POLICY_TEMPLATE.replace("README.md ->", "CHANGELOG.md ->"), encoding="utf-8")
    main(["validate", str(f)])
    assert "WARNING" not in capsys.readouterr().err
    f.write_text("\n".join(ln for ln in DEFAULT_POLICY_TEMPLATE.splitlines() if "README.md ->" not in ln), encoding="utf-8")
    main(["validate", str(f)])
    assert "WARNING" not in capsys.readouterr().err


def test_rge_check_reads_the_same_spelling(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from rge.cli import main
    f = tmp_path / "rge.agsl"
    f.write_text(OWN.format(f="README.md"), encoding="utf-8")
    for given in ("README.md", "readme.md"):
        main(["check", "--policy", str(f), "--agent", "EVERYONE", "--action", "write_file", "--resource", given])
        assert '"escalate"' in capsys.readouterr().out


def test_a_user_who_wants_docs_blocked_copies_the_readme_example(root: Path) -> None:
    readme = (Path(PKG).parents[1] / "README.md").read_text(encoding="utf-8")
    example = [ln for ln in readme.splitlines() if ln.startswith("RULE NO-DOCS")]
    assert len(example) == 3
    policy = DEFAULT_POLICY_TEMPLATE + "\n".join(example) + "\n"
    (root / "w.py").write_text("open('docs/a.md', 'w').write('x')\n", encoding="utf-8")
    assert edit(root, "docs/a.md", policy).decision == "deny"
    for command in ("Remove-Item docs/a.md", "Set-Content docs/a.md x", "python w.py"):
        assert agy(root, command, policy).decision == "deny", command


def test_the_template_explains_the_example() -> None:
    lines = DEFAULT_POLICY_TEMPLATE.splitlines()
    k = next(i for i, ln in enumerate(lines) if ln.startswith("RULE ESC-README-WRITE"))
    assert "CHANGELOG.md" in "".join(lines[k - 3:k]) and "README.md" in lines[k]
    assert not any("DENY-DOCS" in ln for ln in lines) and len(parse_policy(DEFAULT_POLICY_TEMPLATE)) == 17


# --- the hint about the other host -----------------------------------------------------------------------------------

def _init(project: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    out = io.StringIO()
    assert install(project, force=True, stdout=out, stderr=out) == 0
    return out.getvalue()


def _cc(project: Path, home: Path, scope: str = "local", **kw: Any) -> str:
    out = io.StringIO()
    assert cc_install(project_dir=str(project), home=str(home), scope=scope, self_test=False, out=out, err=out, **kw) == 0
    return out.getvalue()


def test_each_setup_names_the_other_one_until_it_is_there(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    first = _init(root, home, monkeypatch)
    assert "Claude Code is not protected" in first and f'rge cc install "{root}"' in first
    assert "Claude Code is not protected" in first.strip().splitlines()[-1]  # the last thing on the screen
    second = _cc(root, home)
    assert "Antigravity" not in second  # rge init ran before
    assert "Claude Code is not protected" not in _init(root, home, monkeypatch)


def test_claude_code_first(root: Path, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    out = _cc(root, home)
    assert "Antigravity is not protected" in out and f'rge init "{root}"' in out


def test_the_hint_with_the_user_scope(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    out = _cc(root, home, scope="user")
    assert "Antigravity is not protected" in out and "each project" in out
    assert "Claude Code is not protected" not in _init(root, home, monkeypatch)  # the user scope covers the project


def test_a_host_that_only_records_is_not_protected(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _cc(root, home, mode="log-only")
    assert "Claude Code is not protected" in _init(root, home, monkeypatch)
    _cc(root, home, mode="enforce")
    assert "Claude Code is not protected" not in _init(root, home, monkeypatch)
    f = root / ".claude" / "settings.json"
    f.write_text('{"disableAllHooks": true}', encoding="utf-8")
    assert "Claude Code is not protected" in _init(root, home, monkeypatch)


def test_a_damaged_settings_file_does_not_stop_rge_init(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text("{broken", encoding="utf-8")
    assert "Claude Code is not protected" in _init(root, home, monkeypatch)
