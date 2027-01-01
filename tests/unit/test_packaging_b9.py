"""Batch 4 item 9: the package is published as rge-guard under the MIT licence; the command and import stay rge.
Round 2 (Astra, Hydrogen): section-aware metadata checks, the full MIT text, version in sync with rge.__version__, the
bundled data files, and the CLI help naming RGE Guard."""

from __future__ import annotations

import io
import re
from contextlib import redirect_stdout
from pathlib import Path

import pytest

import rge
from rge.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
MIT_BODY = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _table(name: str) -> str:
    """The text of one [table] of pyproject.toml (up to the next table header)."""
    m = re.search(rf"^\[{re.escape(name)}\]\n(.*?)(?=^\[|\Z)", PYPROJECT, re.MULTILINE | re.DOTALL)
    assert m, name
    return m.group(1)


def _value(table: str, key: str) -> str:
    m = re.search(rf'^{re.escape(key)} = "([^"]*)"', _table(table), re.MULTILINE)
    assert m, (table, key)
    return m.group(1)


def test_package_name_and_licence() -> None:
    assert _value("project", "name") == "rge-guard"
    assert _value("project", "license") == "MIT"
    assert re.search(r'^license-files = \["LICENSE"\]$', _table("project"), re.MULTILINE)


def test_build_backend_supports_the_licence_fields() -> None:
    assert re.search(r'^requires = \["hatchling>=1\.27"\]', _table("build-system"), re.MULTILINE)


def test_version_matches_the_package() -> None:
    assert _value("project", "version") == rge.__version__


def test_command_and_import_name_stay_rge() -> None:
    assert _value("project.scripts", "rge") == "rge.cli:main"
    assert re.search(r'^packages = \["src/rge"\]$', _table("tool.hatch.build.targets.wheel"), re.MULTILINE)


def test_licence_file_is_the_full_mit_text() -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8").replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    first, copyright_line = head.split("\n", 1)[0], text.split("\n\n")[1]
    assert first == "MIT License"
    assert re.fullmatch(r"Copyright \(c\) 20\d\d \S.*", copyright_line)
    assert text.endswith(MIT_BODY)


@pytest.mark.parametrize("rel", ["agsl/grammar.lark", "agy/policies/agy.agsl", "cc/policies/cc.agsl", "py.typed"])
def test_bundled_data_files_exist(rel: str) -> None:
    assert (Path(rge.__file__).parent / rel).is_file()


def test_cli_help_names_rge_guard() -> None:
    out = io.StringIO()
    with redirect_stdout(out):
        rc = cli_main(["--help"])
    assert rc == 0 and "RGE Guard" in out.getvalue()


def test_readme_names_rge_guard_and_the_licence() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("# RGE Guard")
    assert "MIT: see the LICENSE file" in readme
    assert "](LICENSE)" not in readme  # a relative link breaks on the PyPI page
    assert "Not chosen yet" not in readme
    # PyPI freezes this page with each upload, so it must read correctly once the package is published
    assert "py -m pip install rge-guard" in readme
    assert "Once it is published" not in readme and "path-or-URL-of-this-repository" not in readme
