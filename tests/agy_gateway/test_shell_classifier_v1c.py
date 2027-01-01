"""Step V1c (widened): verb tiers, write-verb targets, redirect and separator fixes, false denies.

Spec: RGE_Notes/step_V1c_widened_spec.md (revision 2). Workspace C:/w, docs_dir_names=("docs",).
Decide-level checks use the bundled policy plus a user rule pair on the plain folder `data`.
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
POLICY = BUNDLED + (
    "RULE DENY-DATA : EVERYONE cannot write_file ON data -> deny ;\n"
    "RULE DENY-DATA-DEL : EVERYONE cannot delete_file ON data -> deny ;\n"
)
WS = "C:/w"
HOME = "c:/users/tester"
PKG_DIR = str(REPO_ROOT / "src" / "rge")
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
CFG = PathConfig(workspace_roots=(WS,), docs_dir_names=("docs",), ide_user_dir=f"{HOME}/.gemini")


def _payload(cmd: str) -> dict[str, Any]:
    return {"workspacePaths": [WS], "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}


def qs(cmd: str) -> set[tuple[str, str]]:
    return {(q.action, q.resource) for q in adapt(_payload(cmd), CFG).queries}


def qlist(cmd: str) -> list[tuple[str, str]]:
    return [(q.action, q.resource) for q in adapt(_payload(cmd), CFG).queries]


def dec(cmd: str, policy: str = POLICY) -> Any:
    return decide(_payload(cmd), policy, NOW, home=HOME, package_dir=PKG_DIR)


def assert_denied(cmd: str, rule: str, policy: str = POLICY) -> None:
    d = dec(cmd, policy)
    assert d.decision == "deny", f"{cmd!r}: {d!r} queries={qlist(cmd)}"
    assert d.reason is not None and rule in d.reason, f"{cmd!r}: expected {rule}, got {d.reason!r}"


def assert_allowed(cmd: str, policy: str = POLICY) -> None:
    d = dec(cmd, policy)
    assert d.decision == "allow", f"{cmd!r}: {d!r} queries={qlist(cmd)}"


# ==============================================================================
# 1. Shipped-policy false allows (audit B3) become denies
# ==============================================================================


@pytest.mark.parametrize(
    "cmd,rule",
    [
        (r"echo hi>docs\a.md", "DENY-DOCS-WRITE"),
        (r"echo hi 1> docs\a.md", "DENY-DOCS-WRITE"),
        (r"echo hi 2> docs\a.md", "DENY-DOCS-WRITE"),
        (r"echo hi 2>docs\err.log", "DENY-DOCS-WRITE"),
        (r"Write-Output hi *> docs\a.md", "DENY-DOCS-WRITE"),
        (r"Write-Output hi *>> docs\a.md", "DENY-DOCS-WRITE"),
        (r"echo a & del docs\a.md", "DENY-DOCS-DEL"),
        (r'cmd /c "echo a & del docs\a.md"', "DENY-DOCS-DEL"),
        ("pandoc in.md --output=docs/out.md", "DENY-DOCS-WRITE"),
        ("pandoc in.md -odocs/out.md", "DENY-DOCS-WRITE"),
        ("dd if=in.bin of=docs/a.md", "DENY-DOCS-WRITE"),
        (r'Set-Content "$PWD\docs\a.md" x', "DENY-DOCS-WRITE"),
        (r"Set-Content ${PWD}\docs\a.md x", "DENY-DOCS-WRITE"),
        (r"Get-ChildItem docs | ForEach-Object { Remove-Item $_.FullName }", "DENY-DOCS-DEL"),
        (r"Get-ChildItem docs | Remove-Item", "DENY-DOCS-DEL"),
        (r"gci docs -Recurse | % { Remove-Item $_ }", "DENY-DOCS-DEL"),
        ('bash -c "rm -rf /c/w/docs"', "DENY-DOCS-DEL"),
        ('sh -c "echo x > /c/w/docs/a.md"', "DENY-DOCS-WRITE"),
        ('Invoke-Expression "Remove-Item docs\\a.md"', "DENY-DOCS-DEL"),
    ],
)
def test_b3_false_allows_now_denied(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


# ==============================================================================
# 2. Write verbs on a plain folder reach user rules (original V1c motivation)
# ==============================================================================


@pytest.mark.parametrize(
    "cmd",
    [
        "Set-Content data/x.csv 'a'",
        "Set-Content -Path data/x.csv -Value a",
        "Set-Content -Value a data/x.csv",
        "Set-Content -Pa data/x.csv -Va a",
        "Set-Content -LiteralPath data/x.csv -Value a",
        "sc data/x.csv a",
        "Add-Content data/x.csv 'a'",
        "ac data/x.csv a",
        "Out-File data/x.csv",
        "'a' | Out-File data/x.csv",
        "Out-File -FilePath data/x.csv -Encoding utf8",
        "New-Item data/x.csv",
        "New-Item -ItemType File -Path data/x.csv",
        "New-Item -ItemType File -Path data -Name x.csv",
        "ni data/x.csv",
        "mkdir data/new",
        "mkdir -Path data/new",
        "touch data/x.csv",
        "Get-Process | Export-Csv data/x.csv -NoTypeInformation",
        "echo a | tee data/x.csv",
        "Tee-Object -FilePath data/x.csv",
        "Invoke-WebRequest https://example.com/y.zip -OutFile data/x.csv",
        "iwr https://example.com/y.zip -OutFile data/x.csv",
        "curl.exe -o data/x.csv https://example.com",
        "curl -odata/x.csv https://example.com",
        "wget -O data/x.csv https://example.com",
        "Copy-Item a.txt data/b.txt",
        "cp a.txt data/b.txt",
        "copy a.txt data/b.txt",
        "Copy-Item -Path a.txt -Destination data/b.txt",
        "Copy-Item -Dest data/b.txt a.txt",
        "xcopy /E /I src data",
        "robocopy src data /E",
        "robocopy /MIR src data",
        "sort -o data/x.csv in.csv",
    ],
)
def test_write_verbs_reach_plain_folder_rule(cmd: str) -> None:
    assert ("write_file", "data") in qs(cmd), qlist(cmd)
    assert_denied(cmd, "DENY-DATA")


@pytest.mark.parametrize(
    "cmd,deleted",
    [
        ("Move-Item data/a.txt out/b.txt", "data"),
        ("mv data/a.txt out/b.txt", "data"),
        ("move data\\a.txt out\\b.txt", "data"),
        ("Rename-Item data/a.txt b.txt", "data"),
        ("ren data\\a.txt b.txt", "data"),
        ('cmd /c rename data\\old.txt new.txt', "data"),
        ("Remove-Item docs\\a.md data\\b.txt", "data"),
        ("robocopy /MIR src data", "data"),
        ("git rm data/a.txt", "data"),
        ("git mv data/a.txt out/b.txt", "data"),
    ],
)
def test_movers_renamers_and_multi_deletes_delete_source(cmd: str, deleted: str) -> None:
    assert ("delete_file", deleted) in qs(cmd), qlist(cmd)


def test_mover_writes_destination_and_renamer_joins_name() -> None:
    assert {("write_file", "out/b.txt"), ("write_file", "out")} <= qs("Move-Item data/a.txt out/b.txt")
    assert ("write_file", "data/b.txt") in qs("Rename-Item data/a.txt b.txt")
    assert ("write_file", "data/x.csv") in qs("New-Item -ItemType File -Path data -Name x.csv")


# ==============================================================================
# 3. Shipped-policy false denies become allows (reads, staging, refs)
# ==============================================================================


@pytest.mark.parametrize(
    "cmd",
    [
        "git add docs/a.md",
        "git commit -F docs/msg.txt",
        "git commit docs/a.md -m 'x'",
        "git branch -m docs/old new",
        "git checkout -b docs/feature",
        "git switch -c docs/feature",
        "git tag docs/v1",
        "git ls-files .agent",
        "git ls-files docs/theory.md",
        "git check-ignore -v .agent/statekeeper/tasks/x.md",
        "git --no-pager grep -n x docs",
        'git grep -E ":[0-9]+" docs/ README.md',
        "git log -n 5 --oneline docs/a.md",
        "git blame docs/a.md",
        "rg TODO docs",
        "rg -n x docs src tests",
        "wc -l docs/a.md",
        "head -n 5 docs/a.md",
        "tail docs/a.md",
        r"Test-Path docs\a.md",
        "Test-Path .agent/statekeeper",
        r"Get-Item .agents\hooks.json | Select-Object Length",
        "Resolve-Path docs",
        "Measure-Object -Line docs/a.md",
        "Get-FileHash docs/a.md",
        "diff docs/a.md docs/b.md",
        "cmp docs/a.md docs/b.md",
        "fc docs\\a.md docs\\b.md",
        "sort docs/a.md",
        "find docs -name '*.md'",
        "Copy-Item docs/a.md backup/a.md",
        "cp docs/a.md backup/",
        'Add-Content scratch/log.txt "docs/ref.txt"',
        "Get-ChildItem dist -Recurse | Remove-Item -Force",
        "echo hi 2>&1",
        "echo hi > $null",
        "echo hi 2>nul",
        "echo hi > NUL",
        "git push -h",
        "git push --dry-run",
        "git push -n origin main",
    ],
)
def test_false_denies_now_allowed(cmd: str) -> None:
    assert_allowed(cmd)


def test_pipeline_delete_targets_upstream_directory() -> None:
    q = qs("Get-ChildItem dist -Recurse | Remove-Item -Force")
    assert ("delete_file", "dist") in q
    assert ("delete_file", "ANY") not in q


def test_pipeline_delete_without_lister_stays_any() -> None:
    assert ("delete_file", "ANY") in qs("$items | Remove-Item")


@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("robocopy src docs /E", "DENY-DOCS-WRITE"),
        ("robocopy /MIR src docs", "DENY-DOCS-WRITE"),
        (r"New-Item -ItemType File -Name docs\notes.md", "DENY-DOCS-WRITE"),
        ("git diff --output docs/p.diff", "DENY-DOCS-WRITE"),
        ("git diff --output=docs/p.diff", "DENY-DOCS-WRITE"),
        (r"Copy-Item -Dest docs\b.txt src.txt", "DENY-DOCS-WRITE"),
        ("git rm docs/a.md", "DENY-DOCS-DEL"),
        ("git mv docs/a.md x.md", "DENY-DOCS-DEL"),
        ("git checkout -- docs/a.md", "DENY-DOCS-WRITE"),
        ("git restore docs/a.md", "DENY-DOCS-WRITE"),
        ("git config --file docs/cfg user.name x", "DENY-DOCS-WRITE"),
        ("Set-Content -Encoding utf8 docs/a.md x", "DENY-DOCS-WRITE"),
        ("Set-Content scratch/x.csv a docs/a.md", "DENY-DOCS-WRITE"),  # safety net: a positional beyond the map
        ("python tools/check.py docs/a.md", "DENY-DOCS-WRITE"),
        ("pytest --junitxml docs/r.xml", "DENY-DOCS-WRITE"),
        ("sort -o docs/a.md in.txt", "DENY-DOCS-WRITE"),
        ("find docs -name '*.tmp' -delete", "DENY-DOCS-WRITE"),
        ('cmd.exe /c "echo # Docs C > docs\\c.md"', "DENY-DOCS-WRITE"),
        ("Copy-Item -Recurse src/skill C:/Users/tester/.gemini/config/skills/x", "DENY-PROTECTED-WRITE"),
        ("Remove-Item -Recurse -Force .agent/statekeeper", "DENY-PROTECTED-DEL"),
    ],
)
def test_real_writes_stay_denied(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


# ==============================================================================
# 4. git clean without -f (D-C) and push escalation
# ==============================================================================


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("git clean -fdx", "force_ask"),
        ("git clean -d", "force_ask"),
        ("git clean --forc -d", "force_ask"),
        ("git -c clean.requireForce=false clean -dx", "force_ask"),
        ("git clean -n", "force_ask"),  # item 20: dry runs ask too
        ("git clean --dry-run -d", "force_ask"),
        ("git clean -i", "force_ask"),  # item 20: `echo 1 | git clean -i` deletes
        ("git push origin main", "force_ask"),
        ("git push", "force_ask"),
    ],
)
def test_git_clean_and_push(cmd: str, expected: str) -> None:
    assert dec(cmd).decision == expected, f"{cmd!r}: {dec(cmd)!r}"


def test_push_dry_run_and_help_use_separate_action() -> None:
    for cmd in ("git push --dry-run", "git push -n", "git push -h", "git push --help"):
        q = qs(cmd)
        assert ("git_push_dryrun", "ANY") in q, (cmd, q)
        assert ("git_push", "ANY") not in q, (cmd, q)


# ==============================================================================
# 5. Interpreters (spec 3.2b): script path is an input; inline code is scanned for writes
# ==============================================================================


@pytest.mark.parametrize(
    "cmd",
    [
        "python -c \"print(open('docs/a.md').read())\"",
        "python -c \"import json; print(json.load(open('docs/a.json')))\"",
        "python -X utf8 -c \"print(open(r'.agents\\rge.agsl', encoding='utf-8').read())\"",
        "node -e \"console.log(require('fs').readFileSync('docs/a.md','utf8'))\"",
        "uv run python -c \"print(open('docs/a.md').read())\"",
        "& \"C:\\x\\python.exe\" -X utf8 -c \"print(open('docs/a.md').read())\"",
        "uv run python .agents/teamwork/x.py",
        "python C:/Users/tester/.gemini/antigravity/brain/abc/scratch/x.py",
        "python -m pytest tests/",
    ],
)
def test_interpreter_reads_allowed(cmd: str) -> None:
    assert_allowed(cmd)


@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("python -c \"open('docs/a.md','w').write('x')\"", "DENY-DOCS-WRITE"),
        ("python -c \"open('docs/a.md', mode='a').write('x')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import pathlib; pathlib.Path('docs/a.md').write_text('x')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import os; os.remove('docs/a.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import shutil; shutil.rmtree('docs')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import pandas as pd; pd.DataFrame().to_csv('docs/a.csv')\"", "DENY-DOCS-WRITE"),
        ("node -e \"require('fs').writeFileSync('docs/a.md','x')\"", "DENY-DOCS-WRITE"),
        ("uv run python tools/gen.py docs/out.md", "DENY-DOCS-WRITE"),
        ("python gen.py --out .agents/x.json", "DENY-PROTECTED-WRITE"),
    ],
)
def test_interpreter_writes_denied(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


# Revision 3 (blind review): AST sinks that a marker list missed, and reads it would have blocked
@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("python -c \"import urllib.request as u; u.urlretrieve('https://x/y', 'docs/y.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import zipfile; zipfile.ZipFile('b.zip').extractall('docs')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import sqlite3; sqlite3.connect('.agents/state.db')\"", "DENY-PROTECTED-WRITE"),
        ("python -c \"import logging; logging.basicConfig(filename='docs/run.log')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import os; os.symlink('README.md', 'docs/l.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"from pathlib import Path; Path('docs/l.md').symlink_to('README.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import os; os.close(os.open('docs/x.txt', os.O_WRONLY | os.O_CREAT))\"", "DENY-DOCS-WRITE"),
        ("python -c \"import gzip; gzip.GzipFile('docs/x.gz', 'wb').close()\"", "DENY-DOCS-WRITE"),
        ("python -c \"import h5py; h5py.File('docs/d.h5', 'w')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import polars as pl; pl.DataFrame({'a': [1]}).write_csv('docs/o.csv')\"", "DENY-DOCS-WRITE"),
        ("python -c \"from pathlib import Path; Path('docs/a.md').replace('docs/b.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import subprocess, sys; subprocess.run(sys.argv[1:])\" rm docs/a.md", "DENY-DOCS-WRITE"),
        ("python -c \"import subprocess; subprocess.run(['rm', 'docs/a.md'])\"", "DENY-DOCS-DEL"),
        ("python -c \"import os; os.system('del docs\\\\a.md')\"", "DENY-DOCS-DEL"),
        ("node -e \"require('fs').openSync('docs/o.txt', 'w')\"", "DENY-DOCS-WRITE"),
        ("node -e \"require('fs').symlinkSync('a', 'docs/b')\"", "DENY-DOCS-WRITE"),
        ("node -p \"require('fs').writeFileSync('docs/a.md', 'x')\"", "DENY-DOCS-WRITE"),
        ("python -m pytest --junitxml docs/r.xml", "DENY-DOCS-WRITE"),
        ("python -m pip install -e .agents/pkg", "DENY-PROTECTED-WRITE"),
        ("@'\nopen('docs/a.md', 'w').write('x')\n'@ | python -", "DENY-DOCS-WRITE"),
    ],
)
def test_inline_code_sinks_denied(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


# Found by the full-corpus flip analysis (dev/R1/flips_v1c.txt), added after the fix:
# (1) \" inside python -c "..." ended the code token early, so the analyser saw a prefix without the sink;
# (2) for sink code, paths inside longer string literals (and all of a here-string's code) were not scanned.
@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("uv run python -c \"x = \\\"a\\\"; from pathlib import Path; Path('docs/C.md').write_text('y')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import subprocess; subprocess.run(f'cp {1} docs/a.md', shell=True)\"", "DENY-DOCS-WRITE"),
        ("@'\nrows = ['5 (README.md, docs/changelog.md)']\nopen('log.csv', 'a').write(str(rows))\n'@ | uv run python -", "DENY-DOCS-WRITE"),
    ],
)
def test_corpus_found_inline_regressions(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


# Corpus false denies (dev/R1/deny_list_v1c_r2.txt): index-only git and read-only subprocess with variable args
@pytest.mark.parametrize(
    "cmd",
    [
        "git reset HEAD docs/AUDIT_CHECKLIST.md",
        "git restore --staged docs/a.md",
        "python -c \"import subprocess; [print(subprocess.check_output(['git', 'log', '-1', '--', f])) for f in ['docs/a.md']]\"",
        "python -c \"import subprocess; f = 'docs/a.md'; print(subprocess.run(['rg', '-n', 'x', f], capture_output=True).stdout)\"",
    ],
)
def test_index_only_git_and_readonly_subprocess_allowed(cmd: str) -> None:
    assert_allowed(cmd)


@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("git reset --hard HEAD docs/a.md", "DENY-DOCS-WRITE"),
        ("git restore --staged --worktree docs/a.md", "DENY-DOCS-WRITE"),
        ("python -c \"import subprocess; f = 'docs/a.md'; subprocess.run(['rm', f])\"", "DENY-DOCS-WRITE"),
        ("python -c \"import subprocess; f = 'docs/a.md'; subprocess.run(['git', 'rm', f])\"", "DENY-DOCS-WRITE"),
    ],
)
def test_worktree_git_and_variable_subprocess_writes_denied(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


@pytest.mark.parametrize(
    "cmd,rule",
    [
        # beam-free diff review: imported names and aliases lost their module prefix
        ("python -c \"from os import remove; remove('docs/a.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"from os import replace; replace('a', 'docs/b')\"", "DENY-DOCS-WRITE"),
        ("python -c \"import os as o; o.remove('docs/a.md')\"", "DENY-DOCS-WRITE"),
        ("python -c \"from shutil import move; move('a', 'docs/b')\"", "DENY-DOCS-WRITE"),
        # cmd-style switches on a lister must not become the pipeline target
        ("dir /s docs | Remove-Item", "DENY-DOCS-DEL"),
    ],
)
def test_review_found_false_allows(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


@pytest.mark.parametrize(
    "cmd,rule",
    [
        # gemini-3.8-flash diff review: false allows and regressions
        ("Get-ChildItem docs | Set-Content -Value overwritten", "DENY-DOCS-WRITE"),
        ("mkdir -Name docs/sub", "DENY-DOCS-WRITE"),
        ("@'\nrm -rf docs/a.md\n'@ | bash", "DENY-DOCS-DEL"),
        ("@'\nRemove-Item docs/a.md\n'@ | powershell -", "DENY-DOCS-DEL"),
        ("python -c \"from pathlib import Path; f = Path('docs/a.md').open('w'); f.write('x')\"", "DENY-DOCS-WRITE"),
        ("python -c \"from pathlib import Path; print('x', file=Path('docs/a.md').open('a'))\"", "DENY-DOCS-WRITE"),
        ("node -e \"require('fs').promises.rm('docs', {recursive: true})\"", "DENY-DOCS-WRITE"),
        ('bash -c "echo hi >& docs/a.md"', "DENY-DOCS-WRITE"),
        ('bash -c "echo hi &> docs/a.md"', "DENY-DOCS-WRITE"),
        ("find src -fprint0 docs/files.txt", "DENY-DOCS-WRITE"),
        ("git -C docs rm a.md", "DENY-DOCS-DEL"),
        ("git -C docs mv a.md b.md", "DENY-DOCS-DEL"),
        ("sort in.txt /O docs\\out.txt", "DENY-DOCS-WRITE"),
        ("wget -P docs https://example.com/f.zip", "DENY-DOCS-WRITE"),
        ("curl --output-dir docs -O https://example.com/f.zip", "DENY-DOCS-WRITE"),
        ("foreach ($f in Get-ChildItem docs) { Remove-Item $f }", "DENY-DOCS-DEL"),
    ],
)
def test_gemini_review_false_allows(cmd: str, rule: str) -> None:
    assert_denied(cmd, rule)


@pytest.mark.parametrize(
    "cmd",
    [
        "git switch --create docs/feature",
        "git switch --force-create docs/feature",
        "git checkout -bdocs/feature",
        "git stash show docs/a.md",
        "git stash list",
        "python -c \"from bs4 import BeautifulSoup; s = BeautifulSoup(open('docs/a.html')); s.nav.extract(); print(s.text)\"",
    ],
)
def test_gemini_review_false_denies(cmd: str) -> None:
    assert_allowed(cmd)


def test_stronger_query_assertions() -> None:
    # multi-target delete keeps every operand; copy out of docs writes only the destination; pipeline delete is
    # on the upstream directory itself, not the conservative ANY
    assert {("delete_file", "DocsDir"), ("delete_file", "data")} <= qs(r"Remove-Item docs\a.md data\b.txt")
    q = qs("Copy-Item docs/a.md backup/a.md")
    assert ("write_file", "backup/a.md") in q and not any(r == "DocsDir" for _, r in q)
    q = qs("Get-ChildItem docs | Remove-Item")
    assert ("delete_file", "DocsDir") in q and ("delete_file", "ANY") not in q


def test_quoted_git_subcommand_does_not_crash() -> None:
    assert dec('git "status"').decision == "allow"


def test_escaped_quotes_and_pipes_inside_inline_code() -> None:
    # Corpus #9103 shape: \" and | inside multi-line python -c "..." split the statement before the write
    cmd = (
        'python -c "\nspec = r\'C:\\Users\\tester\\.gemini\\antigravity\\brain\\other-conv\\scratch\\a.md\'\n'
        'rows = \'\'\'| a | \\"b\\" |\'\'\'\n'
        "with open(spec, 'w') as f:\n    f.write(rows)\n\""
    )
    assert_denied(cmd, "DENY-PROTECTED-WRITE")


@pytest.mark.parametrize(
    "cmd",
    [
        "python -c \"import sys; sys.stdout.write(open('docs/index.md').read())\"",
        "python -c \"from pathlib import Path; print(Path('docs/s.txt').read_text().replace('TODO', 'DONE'))\"",
        "python -c \"import shutil; print(shutil.disk_usage('docs'))\"",
        "python -c \"import ast; print(ast.literal_eval(open('docs/m.txt').read()))\"",
        "python -c \"import subprocess; print(subprocess.check_output(['git', 'log', '-1', '--', 'docs/api.md']))\"",
        "python -c \"import pandas as pd; print(pd.read_csv('docs/a.csv').rename(columns={'a': 'b'}).to_csv())\"",
        "python -c \"print(open('docs/x.md', 'r').read())\" docs/extra.md",
        "python -c\"print(open('docs/x.md').read())\"",
        "uv run .agents/teamwork/x.py",
        "uv run --python 3.11 python .agents/teamwork/x.py",
        "uv run -- python .agents/teamwork/x.py",
        "python -Xutf8 .agents/run.py",
        "python -uB .agents/run.py",
        "node -r ./pre.js .agents/app.js",
        "python -m json.tool docs/a.json",
        "python -m mypy docs/conf.py",
        "python --version",
        "@'\nprint(open('docs/a.md').read())\n'@ | python -",
        "@\"\nimport json\nprint(json.load(open('.agents/hooks.json')))\n\"@ | python -",
    ],
)
def test_inline_code_reads_allowed(cmd: str) -> None:
    assert_allowed(cmd)


# ==============================================================================
# 6. Invariants
# ==============================================================================


PARITY_TARGETS = ["data/x.csv", "docs/x.md", "C:/other/x.txt", ".agents/hooks.json"]


@pytest.mark.parametrize("target", PARITY_TARGETS)
def test_parity_set_content_equals_redirect(target: str) -> None:
    w1 = {q for q in qs(f"Set-Content {target} 'v'") if q[0] == "write_file"}
    w2 = {q for q in qs(f"echo v > {target}") if q[0] == "write_file"}
    assert w1 == w2 and w1, (w1, w2)


@pytest.mark.parametrize("source", ["data/a.txt", "docs/a.md"])
def test_parity_mover_source_includes_remove_item(source: str) -> None:
    d1 = {q for q in qs(f"Move-Item {source} out/b.txt") if q[0] == "delete_file"}
    d2 = {q for q in qs(f"Remove-Item {source}") if q[0] == "delete_file"}
    assert d2 <= d1, (d1, d2)


def test_no_duplicate_queries() -> None:
    lst = qlist("Set-Content docs/x.md 'a'")
    assert len(lst) == len(set(lst)), lst


# Frozen output of 63bbb21 for unknown-tier commands: V1c may add queries, never remove them. Item 27 took out three
# programs that only read what they are given (pytest, markdownlint, pandoc); test_release_test_b27.py covers them.
UNKNOWN_TIER_BASELINE = {
    "python script.py data/in.csv": [("run_command", "ANY")],
    "python tools/check.py docs/a.md": [("run_command", "ANY"), ("write_file", "DocsDir"), ("write_file", "docs"), ("write_file", "docs/a.md")],
    "node build.js .agents/x.json": [("run_command", "ANY"), ("write_file", ".agents"), ("write_file", ".agents/x.json"), ("write_file", "Protected")],
    "make -C docs html": [("run_command", "ANY"), ("write_file", "DocsDir"), ("write_file", "docs")],
    "custom-tool --input docs/a.md --verbose": [("run_command", "ANY"), ("write_file", "DocsDir"), ("write_file", "docs"), ("write_file", "docs/a.md")],
}


@pytest.mark.parametrize("cmd", sorted(UNKNOWN_TIER_BASELINE))
def test_unknown_tier_is_monotone(cmd: str) -> None:
    assert set(UNKNOWN_TIER_BASELINE[cmd]) <= qs(cmd), (cmd, qlist(cmd))


def test_unchanged_commit_message_and_python_write_limit() -> None:
    assert_allowed("git commit -m 'update docs/x.md'")
    # A script that writes data/ without naming it is a stated limit: only run_command
    assert qs("python script.py") == {("run_command", "ANY")}
