"""Architecture and dependency boundary tests for Runtime Governance Engine.

Ensures strict layering:
(a) No module under src/rge/agsl or src/rge/shared imports autogen_core.
(b) No module under src/rge/agy imports autogen_core or rge.governance.{handler,enforcement,context}.
(c) No module anywhere under src/rge (cc/, agy/, agsl/, shared/, cli.py) imports rge.governance,
    autogen_core or opentelemetry, including `from parent import child` and relative imports.
"""

from __future__ import annotations

import ast
from pathlib import Path
import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "rge"

FORBIDDEN_AGY_IMPORTS = (
    "autogen_core",
    "rge.governance.handler",
    "rge.governance.enforcement",
    "rge.governance.context",
)


def _find_matching_imports(
    source_or_path: Path | str,
    prefixes: tuple[str, ...],
) -> list[str]:
    """Inspect AST of a file or source string and find imports matching any prefix.

    `from a import b` is checked as both `a` and `a.b`. Relative imports are resolved
    when a file path under `src/rge` is given (a source string has no package, so its
    relative imports are skipped).
    """
    package: str | None = None
    if isinstance(source_or_path, Path):
        source = source_or_path.read_text(encoding="utf-8")
        loc_prefix = f"{source_or_path.name}:"
        package = _package_of(source_or_path)
    else:
        source = source_or_path
        loc_prefix = "<string>:"

    def banned(name: str) -> bool:
        return any(name == p or name.startswith(p + ".") for p in prefixes)

    tree = ast.parse(source)
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if banned(alias.name):
                    violations.append(f"{loc_prefix}{node.lineno} imports '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_from(node, package)
            if base is None:
                continue
            names = [base] + [f"{base}.{a.name}" if base else a.name for a in node.names if a.name != "*"]
            hit = next((n for n in names if n and banned(n)), None)
            if hit:
                violations.append(f"{loc_prefix}{node.lineno} imports from '{hit}'")

    return violations


def _package_of(path: Path) -> str | None:
    """Dotted package that holds `path`, taken from the parts after the last `src/rge`."""
    parts = path.parts
    starts = [i for i in range(len(parts) - 1) if parts[i] == "src" and parts[i + 1] == "rge"]
    if not starts:
        return None
    mod_parts = list(parts[starts[-1] + 1 : -1])  # folders only; the file name is dropped
    return ".".join(mod_parts)


def _resolve_from(node: ast.ImportFrom, package: str | None) -> str | None:
    """Absolute module named by an ImportFrom, or None if it cannot be resolved."""
    if not node.level:
        return node.module or ""
    if package is None:
        return None
    pkg_parts = package.split(".")
    up = node.level - 1
    if up >= len(pkg_parts):
        return None
    base_parts = pkg_parts[: len(pkg_parts) - up]
    if node.module:
        base_parts.append(node.module)
    return ".".join(base_parts)


def test_agsl_and_shared_do_not_import_autogen_core() -> None:
    """Verify that no module under src/rge/agsl or src/rge/shared imports autogen_core."""
    checked_dirs = [SRC_ROOT / "agsl", SRC_ROOT / "shared"]
    violations: list[str] = []

    for target_dir in checked_dirs:
        assert target_dir.is_dir(), f"Target directory not found: {target_dir}"
        for py_file in target_dir.rglob("*.py"):
            matches = _find_matching_imports(py_file, ("autogen_core",))
            violations.extend(matches)

    assert not violations, (
        "Forbidden autogen_core imports found in agsl/shared:\n" + "\n".join(violations)
    )


def test_agy_does_not_import_autogen_or_runtime_governance_internals() -> None:
    """Verify that src/rge/agy does not import autogen_core or runtime handler/enforcement/context."""
    agy_dir = SRC_ROOT / "agy"
    assert agy_dir.is_dir(), f"agy directory not found: {agy_dir}"

    violations: list[str] = []

    for py_file in agy_dir.rglob("*.py"):
        matches = _find_matching_imports(py_file, FORBIDDEN_AGY_IMPORTS)
        violations.extend(matches)

    assert not violations, (
        "Forbidden imports found in src/rge/agy:\n" + "\n".join(violations)
    )


@pytest.mark.parametrize(
    "scratch_source,prefixes",
    [
        ("import autogen_core\n", ("autogen_core",)),
        ("from autogen_core.tool_agent import ToolException\n", ("autogen_core",)),
        ("from rge.governance.handler import GovernanceHandler\n", ("rge.governance.handler",)),
        ("import rge.governance.enforcement as enf\n", ("rge.governance.enforcement",)),
        ("from rge.governance.context import build_context\n", ("rge.governance.context",)),
    ],
)
def test_architecture_checker_flags_forbidden_imports(
    scratch_source: str,
    prefixes: tuple[str, ...],
) -> None:
    """Verify that _find_matching_imports correctly identifies and flags forbidden import patterns."""
    violations = _find_matching_imports(scratch_source, prefixes)
    assert len(violations) >= 1


# ---------------------------------------------------------------------------
# Batch 4: one boundary over the whole package (replaces the coverage removed
# with the AutoGen monitor in 233e859).
# ---------------------------------------------------------------------------

BANNED_EVERYWHERE = ("rge.governance", "autogen_core", "opentelemetry")


@pytest.mark.parametrize(
    "scratch_source,prefixes",
    [
        # the imported name itself is the banned module
        ("from rge.governance import handler\n", ("rge.governance.handler",)),
        ("from rge import governance\n", ("rge.governance",)),
        ("from opentelemetry import trace\n", ("opentelemetry.trace",)),
    ],
)
def test_architecture_checker_flags_banned_name_imported_from_parent(
    scratch_source: str,
    prefixes: tuple[str, ...],
) -> None:
    """`from parent import child` must be checked as parent.child, not only as parent."""
    assert _find_matching_imports(scratch_source, prefixes), scratch_source


@pytest.mark.parametrize(
    "rel_parts,scratch_source",
    [
        (("agy", "probe.py"), "from ..governance import handler\n"),
        (("agy", "probe.py"), "from .. import governance\n"),
        (("cc", "sub", "probe.py"), "from ...governance.state import SessionState\n"),
        (("shared", "__init__.py"), "from ..governance import audit\n"),
    ],
)
def test_architecture_checker_resolves_relative_imports(
    tmp_path: Path,
    rel_parts: tuple[str, ...],
    scratch_source: str,
) -> None:
    """A relative import inside src/rge must be resolved before the prefix check."""
    probe = tmp_path.joinpath("src", "rge", *rel_parts)
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(scratch_source, encoding="utf-8")
    assert _find_matching_imports(probe, ("rge.governance",)), scratch_source


@pytest.mark.parametrize(
    "scratch_source",
    [
        "import rge.agsl.engine\n",
        "from rge.agsl import engine\n",
        "from rge.governance_notes import x\n",  # shares the text prefix, not the package
        "import opentelemetry_like\n",
    ],
)
def test_architecture_checker_ignores_allowed_imports(scratch_source: str) -> None:
    assert _find_matching_imports(scratch_source, BANNED_EVERYWHERE) == []


def _package_files() -> list[Path]:
    return sorted(SRC_ROOT.rglob("*.py"))


def test_boundary_scan_covers_every_hook_layer() -> None:
    """The scan must include cc/, agy/, agsl/, shared/ and cli.py, so it cannot pass by scanning nothing."""
    rel = {p.relative_to(SRC_ROOT).as_posix() for p in _package_files()}
    assert "cli.py" in rel
    for layer in ("cc", "agy", "agsl", "shared"):
        assert any(r.startswith(layer + "/") for r in rel), f"no files found under {layer}/"


def test_no_module_imports_removed_or_runtime_packages() -> None:
    """No module under src/rge imports rge.governance, autogen_core or opentelemetry."""
    violations: list[str] = []
    for py_file in _package_files():
        violations.extend(_find_matching_imports(py_file, BANNED_EVERYWHERE))
    assert not violations, "Banned imports found in src/rge:\n" + "\n".join(violations)
