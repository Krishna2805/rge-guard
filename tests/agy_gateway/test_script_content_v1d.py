"""Step V1d: the hook reads local script files before they run (spec RGE_Notes/step_V1d_script_content_spec.md rev 1).

A script whose contents (or local imports) have a write sink and name a docs/protected path -> script_write ->
escalate (force_ask). A script that will run but cannot be inspected -> script_uninspected -> escalate.
Every test builds a real workspace in tmp_path.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from rge.agy.adapter import adapt
from rge.agy.hook import decide
from rge.agy.paths import PathConfig
from tests.docs_rules import DOCS_RULES

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLED = DOCS_RULES
OLD_POLICY = (
    "RULE DENY-DOCS-WRITE : EVERYONE cannot write_file ON DocsDir -> deny ;\n"
    "RULE DENY-DOCS-DEL : EVERYONE cannot delete_file ON DocsDir -> deny ;\n"
    "RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;\n"
    "RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;\n"
    "RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate UNLESS APPROVED BY Supervisor ;\n"
)
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
CONV = "11111111-2222-3333-4444-555555555555"


class Env:
    def __init__(self, root: Path) -> None:
        self.ws = root / "ws"
        (self.ws / "docs").mkdir(parents=True)
        (self.ws / ".agents").mkdir()
        (self.ws / "scratch").mkdir()
        self.home = root / "home"
        self.art = self.home / ".gemini" / "antigravity" / "brain" / CONV
        (self.art / "scratch").mkdir(parents=True)

    def file(self, rel: str, text: str | bytes, base: Path | None = None) -> Path:
        p = (base or self.ws) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text, encoding="utf-8")
        return p

    def payload(self, cmd: str, cwd: str | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {"CommandLine": cmd}
        if cwd is not None:
            args["Cwd"] = cwd
        return {
            "workspacePaths": [str(self.ws)],
            "artifactDirectoryPath": str(self.art),
            "toolCall": {"name": "run_command", "args": args},
        }

    def decide(self, cmd: str, policy: str = BUNDLED, cwd: str | None = None) -> Any:
        return decide(self.payload(cmd, cwd), policy, NOW, home=str(self.home), package_dir=PKG_DIR)

    def queries(self, cmd: str) -> set[tuple[str, str]]:
        cfg = PathConfig(
            workspace_roots=(str(self.ws),),
            artifact_dir=str(self.art),
            ide_user_dir=str(self.home / ".gemini"),
            governance_dirs=(PKG_DIR,),
        )
        return {(q.action, q.resource) for q in adapt(self.payload(cmd), cfg).queries}


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


WRITES_DOCS_PY = "from pathlib import Path\nPath('docs/a.md').write_text('x')\n"
READS_DOCS_PY = "print(open('docs/a.md').read())\n"


def _ask(d: Any, rule: str) -> None:
    assert d.decision == "force_ask", d
    assert rule in (d.rule_id or ""), d


# --- A. the basic cases --------------------------------------------------------------------------------------------


def test_script_writing_docs_escalates(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_script_in_artifact_dir_writing_docs_by_absolute_path_escalates(env: Env) -> None:
    p = env.file("scratch/up.py", f"open(r'{env.ws}\\docs\\CLAIMS.md', 'w').write('x')\n", base=env.art)
    _ask(env.decide(f'python "{p}"'), "ESC-SCRIPT-DOCS")


def test_script_surely_writing_protected_is_denied(env: Env) -> None:
    # batch 4 item 4: a sure write of the rule file inside a script is denied like the command itself (it asked before)
    env.file("scratch/p.py", "open('.agents/rge.agsl', 'w').write('')\n")
    d = env.decide("python scratch/p.py")
    assert (d.decision, d.rule_id) == ("deny", "DENY-PROTECTED-WRITE"), d


def test_script_maybe_writing_protected_escalates(env: Env) -> None:
    env.file("scratch/p.py", "import helper\nhelper.go('.agents/rge.agsl')\n")
    _ask(env.decide("python scratch/p.py"), "ESC-SCRIPT-PROTECTED")


def test_script_only_reading_docs_is_allowed(env: Env) -> None:
    env.file("scratch/r.py", READS_DOCS_PY)
    assert env.decide("python scratch/r.py").decision == "allow"


def test_script_writing_own_artifact_dir_is_allowed(env: Env) -> None:
    p = env.file("scratch/w.py", f"open(r'{env.art}\\scratch\\out.txt', 'w').write('x')\n", base=env.art)
    assert env.decide(f'python "{p}"').decision == "allow"


def test_script_content_finding_is_not_also_a_write_file_query(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    qs = env.queries("python scratch/up.py")
    assert ("script_write", "DocsDir") in qs
    assert ("write_file", "DocsDir") not in qs


def test_inline_code_still_denies(env: Env) -> None:
    d = env.decide("python -c \"open('docs/a.md','w').write('x')\"")
    assert d.decision == "deny", d


# --- B. policies without the new rules -----------------------------------------------------------------------------


def test_old_policy_without_script_rules_still_escalates(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide("python scratch/up.py", OLD_POLICY), "RGE-BUILTIN-SCRIPT")


def test_explicit_allow_rule_opts_out(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    policy = OLD_POLICY + "RULE ALLOW-SCRIPTS : EVERYONE can script_write ON DocsDir -> allow ;\n"
    assert env.decide("python scratch/up.py", policy).decision == "allow"


# --- C. invocation forms -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        r"python scratch\up.py",
        "python3 scratch/up.py",
        "py -3 scratch/up.py",
        "python -X utf8 scratch/up.py",
        r"uv run python scratch\up.py",
        "uv run scratch/up.py",
        r'& "C:\Python\python.exe" scratch\up.py',
        "python scratch/up.py --verbose",
    ],
)
def test_python_invocations(env: Env, cmd: str) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide(cmd), "ESC-SCRIPT-DOCS")


def test_language_comes_from_the_interpreter(env: Env) -> None:
    env.file("scratch/up.txt", WRITES_DOCS_PY)
    _ask(env.decide("python scratch/up.txt"), "ESC-SCRIPT-DOCS")


def test_node_script(env: Env) -> None:
    env.file("scratch/w.js", "const fs = require('fs');\nfs.writeFileSync('docs/a.md', 'x');\n")
    _ask(env.decide("node scratch/w.js"), "ESC-SCRIPT-DOCS")


def test_node_template_literal_over_lines(env: Env) -> None:
    env.file("scratch/w.js", "const fs = require('fs');\nconst p = `docs/a.md`;\nfs.writeFileSync(p, `\n  x\n`);\n")
    _ask(env.decide("node scratch/w.js"), "ESC-SCRIPT-DOCS")


@pytest.mark.parametrize(
    "cmd",
    [
        r"pwsh -File scratch\w.ps1",
        r"powershell -ExecutionPolicy Bypass -File scratch\w.ps1",
        r"powershell -NoProfile -f scratch\w.ps1",
        r".\scratch\w.ps1",
        r"& .\scratch\w.ps1",
    ],
)
def test_powershell_files(env: Env, cmd: str) -> None:
    env.file("scratch/w.ps1", "Set-Content -Path docs\\a.md -Value 'x'\n")
    _ask(env.decide(cmd), "ESC-SCRIPT-DOCS")


def test_bash_file(env: Env) -> None:
    env.file("scratch/w.sh", "echo x > docs/a.md\n")
    _ask(env.decide("bash scratch/w.sh"), "ESC-SCRIPT-DOCS")


def test_batch_file_through_cmd(env: Env) -> None:
    env.file("scratch/w.bat", "@echo off\r\necho x > docs\\a.md\r\n")
    _ask(env.decide(r"cmd /c scratch\w.bat"), "ESC-SCRIPT-DOCS")


def test_python_dash_m_local_module(env: Env) -> None:
    env.file("tools/__init__.py", "")
    env.file("tools/gen.py", WRITES_DOCS_PY)
    _ask(env.decide("python -m tools.gen"), "ESC-SCRIPT-DOCS")


def test_code_on_stdin_from_get_content(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide(r"Get-Content scratch\up.py | python -"), "ESC-SCRIPT-DOCS")


def test_code_on_stdin_redirect(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide(r"cmd /c python < scratch\up.py"), "ESC-SCRIPT-DOCS")


def test_script_launched_from_a_ps1_is_inspected(env: Env) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    env.file("scratch/run.ps1", "python scratch\\up.py\n")
    _ask(env.decide(r"pwsh -File scratch\run.ps1"), "ESC-SCRIPT-DOCS")


# --- D. local imports ----------------------------------------------------------------------------------------------


def test_sibling_import_with_the_sink(env: Env) -> None:
    env.file("scratch/helper.py", "def save(p, s):\n    open(p, 'w').write(s)\n")
    env.file("scratch/main.py", "import helper\nhelper.save('docs/a.md', 'x')\n")
    _ask(env.decide("python scratch/main.py"), "ESC-SCRIPT-DOCS")


def test_two_hop_import_chain(env: Env) -> None:
    env.file("scratch/c.py", "def save(p):\n    open(p, 'w').write('x')\n")
    env.file("scratch/b.py", "from c import save\n")
    env.file("scratch/a.py", "from b import save\nsave('docs/a.md')\n")
    _ask(env.decide("python scratch/a.py"), "ESC-SCRIPT-DOCS")


def test_sys_path_insert_literal_dir(env: Env) -> None:
    lib = env.art / "scratch"
    env.file("scratch/libw.py", "def go():\n    open('docs/a.md', 'w').write('x')\n", base=env.art)
    env.file("scratch/m.py", f"import sys\nsys.path.insert(0, r'{lib}')\nimport libw\nlibw.go()\n")
    _ask(env.decide("python scratch/m.py"), "ESC-SCRIPT-DOCS")


def test_package_relative_import(env: Env) -> None:
    env.file("pkg/__init__.py", "")
    env.file("pkg/io_.py", "def w():\n    open('docs/a.md', 'w').write('x')\n")
    env.file("pkg/run.py", "from .io_ import w\nw()\n")
    _ask(env.decide("python -m pkg.run"), "ESC-SCRIPT-DOCS")


def test_stdlib_import_only_is_allowed(env: Env) -> None:
    env.file("scratch/r.py", "import json, os\nprint(json.dumps(os.listdir('docs')))\n")
    assert env.decide("python scratch/r.py").decision == "allow"


def test_import_budget_exhausted_is_uninspected(env: Env) -> None:
    for k in range(70):
        env.file(f"scratch/m{k}.py", f"import m{k + 1}\n" if k < 69 else "x = 1\n")
    env.file("scratch/top.py", "import m0\n")
    _ask(env.decide("python scratch/top.py"), "ESC-SCRIPT-UNINSPECTED")


def test_project_sized_import_graph_fits_the_budget(env: Env) -> None:
    # rev 2: real project entry points import ~33 local modules (dev/R1/fa/v1d_flips.txt)
    for k in range(40):
        env.file(f"scratch/m{k}.py", f"import m{k + 1}\n" if k < 39 else "x = 1\n")
    env.file("scratch/top.py", "import m0\n")
    assert env.decide("python scratch/top.py").decision == "allow"


def test_quoted_path_alone_on_a_line_is_not_a_run(env: Env) -> None:
    # PowerShell prints a quoted string; the backtick-continued pytest line in corpus #1942 looked like this
    env.file("scratch/up.py", WRITES_DOCS_PY)
    cmd = 'python -m pytest -q `\n  "scratch\\up.py"'
    assert not any(a.startswith("script_") for a, _ in env.queries(cmd))


def test_escaped_quote_operand_is_unwrapped(env: Env) -> None:
    # corpus #10063: cmd.exe /c "echo {...} | python \"<path>\" PreToolUse"
    p = env.file("scratch/up.py", WRITES_DOCS_PY)
    _ask(env.decide(f'cmd.exe /c "echo x | python \\"{p}\\" PreToolUse"'), "ESC-SCRIPT-DOCS")


# --- E. full-file analysis gaps the reviewers named ------------------------------------------------------------------


def test_docs_literal_after_many_constants(env: Env) -> None:
    pad = "\n".join(f"s{k} = 'pad{k}'" for k in range(300))
    env.file("scratch/up.py", pad + "\nopen('docs/a.md', 'w').write('x')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_aliased_open(env: Env) -> None:
    env.file("scratch/up.py", "fn = open\nfn('docs/a.md', 'w').write('x')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_aliased_bound_writer(env: Env) -> None:
    env.file("scratch/up.py", "from pathlib import Path\nw = Path('docs/a.md').write_text\nw('x')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_fileinput_inplace(env: Env) -> None:
    env.file("scratch/up.py", "import fileinput\nfor line in fileinput.input('docs/a.md', inplace=True):\n    print(line, end='')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_nested_push_is_kept_when_a_sink_exists(env: Env) -> None:
    env.file("scratch/up.py", "import subprocess\nopen('scratch/log.txt', 'w').write('x')\nsubprocess.run(['git', 'push'])\n")
    assert ("git_push", "ANY") in env.queries("python scratch/up.py")


def test_nested_shell_delete_becomes_script_write(env: Env) -> None:
    env.file("scratch/up.py", "import os\nos.system('del docs\\\\a.md')\n")
    qs = env.queries("python scratch/up.py")
    assert ("script_write", "DocsDir") in qs
    assert ("delete_file", "DocsDir") not in qs


# --- F. incomplete inspection and safe reading -----------------------------------------------------------------------


def test_oversized_file_is_uninspected(env: Env) -> None:
    env.file("scratch/big.py", "x = 1\n" * 50_000)
    _ask(env.decide("python scratch/big.py"), "ESC-SCRIPT-UNINSPECTED")


def test_undecodable_file_is_uninspected(env: Env) -> None:
    env.file("scratch/l1.py", "s = 'caf\xe9'\n".encode("latin-1"))
    _ask(env.decide("python scratch/l1.py"), "ESC-SCRIPT-UNINSPECTED")


def test_utf16_bom_powershell_file_is_read(env: Env) -> None:
    env.file("scratch/w.ps1", "\ufeffSet-Content -Path docs\\a.md -Value 'x'\n".encode("utf-16-le"))
    _ask(env.decide(r"pwsh -File scratch\w.ps1"), "ESC-SCRIPT-DOCS")


def test_unparseable_python_is_uninspected(env: Env) -> None:
    env.file("scratch/bad.py", "def (:\n")
    _ask(env.decide("python scratch/bad.py"), "ESC-SCRIPT-UNINSPECTED")


@pytest.mark.parametrize("cmd", [r"python \\server\share\x.py", "python //server/share/x.py", r"python \\?\C:\x.py"])
def test_unc_and_device_paths_are_uninspected(env: Env, cmd: str) -> None:
    _ask(env.decide(cmd), "ESC-SCRIPT-UNINSPECTED")


def test_unc_path_is_never_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    real_stat, real_exists = os.stat, os.path.exists

    def guard_stat(p: Any, *a: Any, **k: Any) -> Any:
        assert not str(p).replace("/", "\\").startswith("\\\\"), f"touched {p}"
        return real_stat(p, *a, **k)

    def guard_exists(p: Any) -> bool:
        assert not str(p).replace("/", "\\").startswith("\\\\"), f"touched {p}"
        return real_exists(p)

    monkeypatch.setattr(os, "stat", guard_stat)
    monkeypatch.setattr(os.path, "exists", guard_exists)
    env.decide(r"python \\server\share\x.py")


def test_alternate_stream_is_uninspected(env: Env) -> None:
    _ask(env.decide("python scratch/x.py:hidden"), "ESC-SCRIPT-UNINSPECTED")


def test_unc_literal_in_script_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    real_exists = os.path.exists

    def guard_exists(p: Any) -> bool:
        assert not str(p).replace("/", "\\").startswith("\\\\"), f"touched {p}"
        return real_exists(p)

    monkeypatch.setattr(os.path, "exists", guard_exists)
    env.file("scratch/u.py", "open(r'\\\\server\\share\\out.txt', 'w').write('x')\n")
    assert env.decide("python scratch/u.py").decision == "allow"


# --- G. missing files and same-command writes ----------------------------------------------------------------------


def test_missing_script_is_allowed(env: Env) -> None:
    assert env.decide("python scratch/nope.py").decision == "allow"


def test_variable_script_path_is_not_inspected(env: Env) -> None:
    assert env.decide("python $s").decision == "allow"


def test_script_written_earlier_in_the_same_command(env: Env) -> None:
    # step B3 S3 (spec rev 2 R2 replaces 2.2): a single-quoted literal is checked from its content; an expandable
    # value is still not inspected
    assert env.decide("Set-Content scratch\\x.py 'print(1)'; python scratch\\x.py").decision == "allow"
    _ask(env.decide('Set-Content scratch\\x.py "print(1)"; python scratch\\x.py'), "ESC-SCRIPT-UNINSPECTED")


def test_existing_script_rewritten_earlier_in_the_same_command(env: Env) -> None:
    env.file("scratch/x.py", "print(1)\n")
    _ask(env.decide("Copy-Item other.py scratch\\x.py; python scratch\\x.py"), "ESC-SCRIPT-UNINSPECTED")


def test_unrelated_earlier_write_does_not_matter(env: Env) -> None:
    env.file("scratch/x.py", "print(1)\n")
    assert env.decide("Set-Content scratch\\notes.txt 'a'; python scratch\\x.py").decision == "allow"


# --- H. documented exclusions --------------------------------------------------------------------------------------


def test_pytest_is_not_inspected(env: Env) -> None:
    env.file("tests/test_w.py", WRITES_DOCS_PY)
    qs = env.queries("python -m pytest tests")
    assert not any(a in ("script_write", "script_uninspected") for a, _ in qs)


# --- I. review round (dev/V1d_EVIDENCE.txt): leads from GPT-6 Astra and Gemini 4 Hydrogen --------------------------


class _NetGuard:
    """Records every file-system call on a UNC path or on the drive letters in ``remote``. It raises OSError (as a
    real unreachable share would), and the test asserts on ``hits``, because the adapter catches exceptions."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, remote: tuple[str, ...] = ()) -> None:
        import os

        self.hits: list[str] = []
        self.remote = tuple(r.lower() for r in remote)
        for mod, name in (
            (os, "stat"), (os, "lstat"), (os, "open"), (os, "readlink"), (os.path, "exists"), (os.path, "realpath"),
        ):
            monkeypatch.setattr(mod, name, self._wrap(getattr(mod, name), name))

    def _wrap(self, real: Any, name: str) -> Any:
        def inner(p: Any, *a: Any, **k: Any) -> Any:
            s = str(p).replace("/", "\\")
            if s.startswith("\\\\") or (self.remote and s.lower().startswith(self.remote)):
                self.hits.append(f"{name}({p})")
                raise OSError("blocked network access in test")
            return real(p, *a, **k)

        return inner


def test_unc_operand_is_uninspected_without_any_touch(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    g = _NetGuard(monkeypatch)
    _ask(env.decide(r"python \\server\share\x.py"), "ESC-SCRIPT-UNINSPECTED")
    assert g.hits == []


def test_unc_literal_with_docs_keyword_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.file("scratch/u.py", "open(r'\\\\server\\share\\docs\\out.txt', 'w').write('x')\n")
    g = _NetGuard(monkeypatch)
    assert env.decide("python scratch/u.py").decision == "allow"
    assert g.hits == []


def test_slash_backslash_unc_literal_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.file("scratch/u.py", "open(r'\\/server/share/docs/a.md', 'w').write('x')\n")
    g = _NetGuard(monkeypatch)
    env.decide("python scratch/u.py")
    assert g.hits == []


def test_unc_write_inside_a_ps1_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.file("scratch/w.ps1", "Set-Content -LiteralPath '\\\\server\\share\\x.txt' -Value x\n")
    g = _NetGuard(monkeypatch)
    env.decide(r"pwsh -File scratch\w.ps1")
    assert g.hits == []


@pytest.mark.parametrize("cmd", [r'& "\\server\share\evil.ps1"', r'cmd /c python < "\\server\share\x.py"'])
def test_unc_in_command_text_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch, cmd: str) -> None:
    g = _NetGuard(monkeypatch)
    env.decide(cmd)
    assert g.hits == []


def test_remote_drive_literal_is_not_touched(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    from rge.agy import paths

    monkeypatch.setattr(paths, "_drive_is_remote", lambda d: d.lower().startswith("z"))
    env.file("scratch/z.py", "open(r'Z:\\docs\\a.md', 'w').close()\n")
    g = _NetGuard(monkeypatch, remote=("z:",))
    env.decide("python scratch/z.py")
    assert g.hits == []


def test_chained_symlinks_to_unc_are_not_followed(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    hop, link = env.ws / "scratch" / "hop.py", env.ws / "scratch" / "link.py"
    try:
        os.symlink(r"\\server\share\x.py", hop)
        os.symlink(hop, link)
    except OSError:
        pytest.skip("symlinks need developer mode or admin on this machine")
    g = _NetGuard(monkeypatch)
    _ask(env.decide(r"python scratch\link.py"), "ESC-SCRIPT-UNINSPECTED")
    assert g.hits == []


def test_local_device_prefix_literal_still_counts(env: Env) -> None:
    env.file("scratch/d.py", f"open(r'\\\\?\\{env.ws}\\docs\\a.md', 'w').close()\n")
    _ask(env.decide("python scratch/d.py"), "ESC-SCRIPT-DOCS")


def test_node_escaped_backslashes(env: Env) -> None:
    js = str(env.ws).replace("\\", "\\\\")
    env.file("scratch/w.js", f"require('fs').writeFileSync('{js}\\\\docs\\\\a.md', 'x');\n")
    _ask(env.decide("node scratch/w.js"), "ESC-SCRIPT-DOCS")


def test_two_scripts_sharing_a_helper(env: Env) -> None:
    env.file("scratch/lib.py", "def w(p):\n    open(p, 'w').write('x')\n")
    env.file("scratch/ok.py", "import lib\nlib.w('scratch/out.txt')\n")
    env.file("scratch/write.py", "import lib\nlib.w('docs/a.md')\n")
    _ask(env.decide(r"python scratch\ok.py; python scratch\write.py"), "ESC-SCRIPT-DOCS")


def test_module_written_earlier_in_the_same_command(env: Env) -> None:
    env.file("evil.py", WRITES_DOCS_PY)
    _ask(env.decide("Copy-Item evil.py fresh.py; python -m fresh"), "ESC-SCRIPT-UNINSPECTED")


def test_imported_helper_rewritten_earlier(env: Env) -> None:
    env.file("scratch/helper.py", "")
    env.file("scratch/main.py", "import helper\n")
    env.file("evil.py", WRITES_DOCS_PY)
    _ask(env.decide(r"Copy-Item evil.py scratch\helper.py; python scratch\main.py"), "ESC-SCRIPT-UNINSPECTED")


def test_new_helper_written_earlier(env: Env) -> None:
    env.file("scratch/main.py", "import helper\n")
    _ask(env.decide(r"Set-Content scratch\helper.py 'x = 1'; python scratch\main.py"), "ESC-SCRIPT-UNINSPECTED")


def test_top_level_package_init_runs_under_dash_m(env: Env) -> None:
    env.file("tools/__init__.py", WRITES_DOCS_PY)
    env.file("tools/__main__.py", "print('ok')\n")
    _ask(env.decide("python -m tools"), "ESC-SCRIPT-DOCS")


def test_from_package_import_subpackage(env: Env) -> None:
    env.file("scratch/pkg/__init__.py", "")
    env.file("scratch/pkg/sub/__init__.py", WRITES_DOCS_PY)
    env.file("scratch/main.py", "from pkg import sub\n")
    _ask(env.decide("python scratch/main.py"), "ESC-SCRIPT-DOCS")


def test_relative_sys_path_entry_resolves_against_cwd(env: Env) -> None:
    env.file("lib/helper.py", WRITES_DOCS_PY)
    env.file("scratch/main.py", "import sys\nsys.path.insert(0, 'lib')\nimport helper\n")
    _ask(env.decide("python scratch/main.py"), "ESC-SCRIPT-DOCS")


def test_sys_path_insert_front_wins_over_script_dir(env: Env) -> None:
    env.file("scratch/helper.py", "x = 1\n")
    lib = env.file("libdir/helper.py", WRITES_DOCS_PY).parent
    env.file("scratch/main.py", f"import sys\nsys.path.insert(0, r'{lib}')\nimport helper\n")
    _ask(env.decide("python scratch/main.py"), "ESC-SCRIPT-DOCS")


def test_cwd_inside_docs_with_bare_literal(env: Env) -> None:
    env.file("scratch/a.py", "open('a.md', 'w').close()\n")
    _ask(env.decide(rf"python {env.ws}\scratch\a.py", cwd=str(env.ws / "docs")), "ESC-SCRIPT-DOCS")


def test_nesting_too_deep_is_not_silently_allowed(env: Env) -> None:
    env.file("scratch/a.py", "import subprocess\nsubprocess.run(['python', 'scratch/b.py'])\n")
    env.file("scratch/b.py", "import subprocess\nsubprocess.run(['python', 'scratch/c.py'])\n")
    env.file("scratch/c.py", "import subprocess\nsubprocess.run(['python', 'scratch/d.py'])\n")
    env.file("scratch/d.py", WRITES_DOCS_PY)
    d = env.decide("python scratch/a.py")
    assert d.decision == "force_ask", d


def test_attached_stdin_redirect(env: Env) -> None:
    env.file("scratch/w.py", WRITES_DOCS_PY)
    _ask(env.decide(r'cmd /c "python - <scratch\w.py"'), "ESC-SCRIPT-DOCS")


def test_every_file_piped_to_python_is_read(env: Env) -> None:
    env.file("safe.py", "print(1)\n")
    env.file("evil.py", WRITES_DOCS_PY)
    _ask(env.decide('cmd /c "type safe.py evil.py | python -"'), "ESC-SCRIPT-DOCS")


def test_subprocess_argument_with_a_space(env: Env) -> None:
    env.file("scratch/my script.py", WRITES_DOCS_PY)
    env.file("scratch/launch.py", "import subprocess\nsubprocess.run(['python', 'scratch/my script.py'])\n")
    _ask(env.decide("python scratch/launch.py"), "ESC-SCRIPT-DOCS")


def test_local_module_shadowing_a_readonly_tool(env: Env) -> None:
    env.file("mypy.py", WRITES_DOCS_PY)
    _ask(env.decide("python -m mypy"), "ESC-SCRIPT-DOCS")


def test_aliased_os_remove(env: Env) -> None:
    env.file("scratch/up.py", "import os\nerase = os.remove\nerase('docs/a.md')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_aliased_open_without_a_chained_write(env: Env) -> None:
    env.file("scratch/up.py", "fn = open\nf = fn('docs/a.md', 'w')\nf.close()\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_fileinput_positional_inplace(env: Env) -> None:
    env.file("scratch/up.py", "import fileinput\nfor line in fileinput.input('docs/a.md', True):\n    print(line, end='')\n")
    _ask(env.decide("python scratch/up.py"), "ESC-SCRIPT-DOCS")


def test_node_long_template_literal(env: Env) -> None:
    pad = "x" * 400
    env.file("scratch/w.js", f"const fs = require('fs');\nconst p = `{pad} docs/a.md`;\nfs.writeFileSync(p.split(' ')[1], 'x');\n")
    _ask(env.decide("node scratch/w.js"), "ESC-SCRIPT-DOCS")


def test_node_promises_bare_rm(env: Env) -> None:
    env.file("scratch/w.mjs", "import { rm } from 'node:fs/promises';\nawait rm('docs/a.md');\n")
    _ask(env.decide("node scratch/w.mjs"), "ESC-SCRIPT-DOCS")


@pytest.mark.parametrize("cmd", ["node --check scratch/w.js", "bash -n scratch/w.sh"])
def test_syntax_checks_do_not_run_the_script(env: Env, cmd: str) -> None:
    env.file("scratch/w.js", "require('fs').writeFileSync('docs/a.md', 'x');\n")
    env.file("scratch/w.sh", "echo x > docs/a.md\n")
    assert env.decide(cmd).decision == "allow"


@pytest.mark.parametrize(
    ("name", "text", "cmd"),
    [
        ("scratch/c.ps1", "# See docs/a.md\nWrite-Output 'ok'\n", r"pwsh -File scratch\c.ps1"),
        ("scratch/c.sh", "# see docs/a.md\necho ok\n", "bash scratch/c.sh"),
        ("scratch/c.bat", "@echo off\r\nREM see docs\\a.md\r\n:: and docs\\b.md\r\necho ok\r\n", r"cmd /c scratch\c.bat"),
    ],
)
def test_comments_in_shell_files_do_not_prompt(env: Env, name: str, text: str, cmd: str) -> None:
    env.file(name, text)
    assert env.decide(cmd).decision == "allow"


def test_many_missing_imports_stay_fast(env: Env) -> None:
    import time

    env.file("scratch/m.py", "import absent\n" * 5000)
    t0 = time.perf_counter()  # wall clock on purpose: slow file lookups count here
    assert env.decide("python scratch/m.py").decision == "allow"
    assert time.perf_counter() - t0 < 20.0


@pytest.mark.parametrize("cmd", [r"pwsh scratch\w.ps1", r"pwsh -File:scratch\w.ps1"])
def test_powershell_positional_and_attached_file(env: Env, cmd: str) -> None:
    env.file("scratch/w.ps1", "Set-Content -Path docs\\a.md -Value 'x'\n")
    _ask(env.decide(cmd), "ESC-SCRIPT-DOCS")


def test_bash_option_with_a_value(env: Env) -> None:
    env.file("scratch/w.sh", "echo x > docs/a.md\n")
    _ask(env.decide("bash -o pipefail scratch/w.sh"), "ESC-SCRIPT-DOCS")


def test_quoted_script_with_arguments_inside_a_wrapper(env: Env) -> None:
    env.file("scratch/w.sh", "echo x > docs/a.md\n")
    _ask(env.decide("bash -c '\"./scratch/w.sh\" arg1'"), "ESC-SCRIPT-DOCS")


@pytest.mark.parametrize("cmd", [r"uv --quiet run python scratch\up.py", "uv run -m tools.gen"])
def test_uv_forms(env: Env, cmd: str) -> None:
    env.file("scratch/up.py", WRITES_DOCS_PY)
    env.file("tools/__init__.py", "")
    env.file("tools/gen.py", WRITES_DOCS_PY)
    _ask(env.decide(cmd), "ESC-SCRIPT-DOCS")


def test_copy_into_dot_does_not_flag_every_script(env: Env) -> None:
    # `.` names the cwd, not a file; recording it would make every script under the cwd "written earlier".
    # (At the workspace root itself a write to `.` is `write_file ANY` and denied: pre-existing, not V1d.)
    env.file("scratch/r.py", READS_DOCS_PY)
    d = env.decide(r"Copy-Item ..\other\a.txt .; python r.py", cwd=str(env.ws / "scratch"))
    assert d.decision == "allow", d


def test_os_open_read_only_with_binary_flag(env: Env) -> None:
    env.file("scratch/r.py", "import os\nfd = os.open('docs/a.md', os.O_RDONLY | os.O_BINARY)\nos.close(fd)\n")
    assert env.decide("python scratch/r.py").decision == "allow"


def test_import_named_like_a_device_is_not_opened(env: Env) -> None:
    env.file("scratch/r.py", "try:\n    import aux\nexcept ImportError:\n    pass\nprint(1)\n")
    assert env.decide("python scratch/r.py").decision == "allow"


@pytest.mark.parametrize("cwd", ["scratch", " ", "."])
def test_relative_or_blank_cwd(env: Env, cwd: str) -> None:
    env.file("scratch/r.py", "print(1)\n")
    env.file("scratch/scratch/r.py", "print(1)\n")
    assert env.decide(r"python scratch\r.py", cwd=cwd).decision == "allow"


def test_backtick_continued_arguments_are_not_scripts(env: Env) -> None:
    # corpus 1942: `"...\test_x.py" `` on its own line is an argument of the line above, not a script run
    env.file("tests/test_x.py", WRITES_DOCS_PY)
    cmd = 'python -m pytest -q `\n  "tests\\test_x.py" `\n  "tests\\test_x.py"'
    assert env.decide(cmd).decision == "allow"


@pytest.mark.parametrize("cmd", [
    "Remove-Item -Force venv; python -m venv venv",  # corpus 1222: a delete creates no script
    r"Remove-Item scratch\old.py; python scratch\r.py",
])
def test_deleted_paths_are_not_written_scripts(env: Env, cmd: str) -> None:
    env.file("scratch/r.py", "print(1)\n")
    assert env.decide(cmd).decision == "allow"


def test_rename_destination_still_counts_as_written(env: Env) -> None:
    env.file("scratch/a.py", "print(1)\n")
    _ask(env.decide(r"Rename-Item scratch\b.txt a.py; python scratch\a.py"), "ESC-SCRIPT-UNINSPECTED")


def test_backtick_continuation_joins_the_statement(env: Env) -> None:
    from rge.agy.adapter import _split_statements

    assert _split_statements("a `\r\n  b ; c") == [("a    b", False), ("c", False)]
    env.file("scratch/w.py", WRITES_DOCS_PY)
    _ask(env.decide("python `\n  scratch\\w.py"), "ESC-SCRIPT-DOCS")
