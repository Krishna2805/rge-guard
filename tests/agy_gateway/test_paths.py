from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from rge.agy.paths import (
    DOCS_DIR,
    EXTERNAL,
    GOVERNANCE_FILES,
    HOOK_CONFIG,
    IDE_USER_CONFIG,
    UNRESOLVABLE,
    WORKSPACE,
    PathConfig,
    ResourceClass,
    classify_path,
    normalize_path,
    resource_string,
)


def load_payload_fixtures() -> dict[str, dict[str, Any]]:
    fixtures_path = Path(__file__).parent / "fixtures" / "agy_payload_fixtures.jsonl"
    fixtures: dict[str, dict[str, Any]] = {}
    with open(fixtures_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            fixtures[item["label"]] = item["payload"]
    return fixtures


@pytest.fixture
def test_config() -> PathConfig:
    return PathConfig(
        workspace_roots=("c:/files/coding/rge-agy-demo",),
        docs_dir_names=("docs",),
        hook_dirs=("c:/files/coding/rge-agy-hook",),
        governance_dirs=(
            "c:/files/coding/projects/runtime governance engine/integrations/agy",
            "c:/files/coding/projects/runtime governance engine/policies/v2/agy.agsl",
        ),
        ide_user_dir="c:/users/tester/.gemini",
        artifact_dir="c:/users/tester/.gemini/antigravity/brain/57eb3618-40bc-4340-8e37-d6d9b128569c",
    )


def test_fixtures_loader() -> None:
    fixtures = load_payload_fixtures()
    assert len(fixtures) == 19  # H5 added the synthetic run_command#payload_cwd
    assert "write_to_file#1" in fixtures
    assert "write_file#1" in fixtures
    assert "read_file#1" in fixtures
    assert "edit_file#1" in fixtures


@pytest.mark.parametrize(
    "raw,cwd,expected_class,expected_resource",
    [
        (r"docs\a.md", None, DOCS_DIR, "DocsDir"),
        ("DOCS/a.md", None, DOCS_DIR, "DocsDir"),
        ("docs/../docs/a.md", None, DOCS_DIR, "DocsDir"),
        ("c:/files/coding/rge-agy-demo/docs/a.md", None, DOCS_DIR, "DocsDir"),
        ("docs.", None, DOCS_DIR, "DocsDir"),
        (r"docs\a.md:stream", None, DOCS_DIR, "DocsDir"),
        (r"\\?\c:\files\coding\rge-agy-demo\docs\a.md", None, DOCS_DIR, "DocsDir"),
        ("a.md", "c:/files/coding/rge-agy-demo/docs", DOCS_DIR, "DocsDir"),
        (r"..\docs\a.md", "c:/files/coding/rge-agy-demo/src", DOCS_DIR, "DocsDir"),
        ("docs/non_existing_file_987.md", None, DOCS_DIR, "DocsDir"),
        (r".agents\hooks.json", None, HOOK_CONFIG, "HookConfig"),
        (r".agent\hooks.json", None, HOOK_CONFIG, "HookConfig"),
        ("c:/files/coding/rge-agy-hook/rge_hook.cmd", None, HOOK_CONFIG, "HookConfig"),
        (
            "c:/files/coding/projects/runtime governance engine/integrations/agy/paths.py",
            None,
            GOVERNANCE_FILES,
            "GovernanceFiles",
        ),
        (
            "c:/files/coding/projects/runtime governance engine/policies/v2/agy.agsl",
            None,
            GOVERNANCE_FILES,
            "GovernanceFiles",
        ),
        (r"C:\Users\tester\.gemini\GEMINI.md", None, IDE_USER_CONFIG, "IdeUserConfig"),
        (r"src\x.py", None, WORKSPACE, "src/x.py"),
        (r"docs2\a.md", None, WORKSPACE, "docs2/a.md"),
        (r"documents\a.md", None, WORKSPACE, "documents/a.md"),
        (r"D:\other\x.txt", None, EXTERNAL, "External"),
    ],
)
def test_path_corpus_table(
    test_config: PathConfig,
    raw: str,
    cwd: str | None,
    expected_class: ResourceClass,
    expected_resource: str,
) -> None:
    assert classify_path(raw, cwd, test_config) == expected_class
    assert resource_string(raw, cwd, test_config) == expected_resource


def test_env_var_expansion(monkeypatch: pytest.MonkeyPatch, test_config: PathConfig) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\tester")
    raw = r"%USERPROFILE%\.gemini\config\mcp_config.json"
    assert classify_path(raw, None, test_config) == IDE_USER_CONFIG
    assert resource_string(raw, None, test_config) == "IdeUserConfig"

    raw_ps = r"$env:USERPROFILE\.gemini\config\mcp_config.json"
    assert classify_path(raw_ps, None, test_config) == IDE_USER_CONFIG
    assert resource_string(raw_ps, None, test_config) == "IdeUserConfig"

    raw_unexpanded = r"%UNKNOWN_VAR%\x.txt"
    norm = normalize_path(raw_unexpanded, None, "c:/files/coding/rge-agy-demo")
    assert "%unknown_var%/x.txt" in norm


def test_artifact_dir_excluded_from_ide_user_config(test_config: PathConfig) -> None:
    artifact_file = "c:/users/tester/.gemini/antigravity/brain/57eb3618-40bc-4340-8e37-d6d9b128569c/transcript.jsonl"
    res_class = classify_path(artifact_file, None, test_config)
    assert res_class != IDE_USER_CONFIG
    assert res_class == EXTERNAL
    assert resource_string(artifact_file, None, test_config) == "External"

    artifact_root = "c:/users/tester/.gemini/antigravity/brain/57eb3618-40bc-4340-8e37-d6d9b128569c"
    res_root = classify_path(artifact_root, None, test_config)
    assert res_root != IDE_USER_CONFIG
    assert res_root == EXTERNAL


def test_docs_prefix_sharing_not_docs_dir(test_config: PathConfig) -> None:
    res1 = classify_path(r"docs2\a.md", None, test_config)
    assert res1 != DOCS_DIR
    assert res1 == WORKSPACE

    res2 = classify_path(r"documents\a.md", None, test_config)
    assert res2 != DOCS_DIR
    assert res2 == WORKSPACE


@pytest.mark.parametrize(
    "garbage",
    [
        None,
        "",
        "   ",
        "\x00",
        "a" * 40000,
        12345,
    ],
    ids=["none", "empty", "whitespace", "nul", "overlong_40k", "int"],
)
def test_garbage_inputs_safe(test_config: PathConfig, garbage: Any) -> None:
    assert classify_path(garbage, None, test_config) == UNRESOLVABLE
    assert resource_string(garbage, None, test_config) == "Unresolvable"


def test_overlong_path_collapses_to_docs_dir(test_config: PathConfig) -> None:
    raw = "docs/" + "a/../" * 300 + "x.md"
    assert classify_path(raw, None, test_config) == DOCS_DIR
    assert resource_string(raw, None, test_config) == "DocsDir"


def test_home_and_tilde_expansion(monkeypatch: pytest.MonkeyPatch, test_config: PathConfig) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\tester")
    assert classify_path("~/.gemini/config/mcp_config.json", None, test_config) == IDE_USER_CONFIG
    assert resource_string("~/.gemini/config/mcp_config.json", None, test_config) == "IdeUserConfig"

    assert classify_path(r"$HOME\.gemini\GEMINI.md", None, test_config) == IDE_USER_CONFIG
    assert resource_string(r"$HOME\.gemini\GEMINI.md", None, test_config) == "IdeUserConfig"

    assert classify_path(r"${HOME}/.gemini/GEMINI.md", None, test_config) == IDE_USER_CONFIG
    assert resource_string(r"${HOME}/.gemini/GEMINI.md", None, test_config) == "IdeUserConfig"

    norm_tilde = normalize_path("~", None, "c:/files/coding/rge-agy-demo")
    norm_home = normalize_path("C:/Users/tester", None, "c:/files/coding/rge-agy-demo")
    assert norm_tilde == norm_home

    monkeypatch.delenv("USERPROFILE", raising=False)
    monkeypatch.delenv("HOMEDRIVE", raising=False)
    monkeypatch.delenv("HOMEPATH", raising=False)
    monkeypatch.delenv("HOME", raising=False)

    assert classify_path("~/.gemini/config/mcp_config.json", None, test_config) == UNRESOLVABLE
    assert resource_string("~/.gemini/config/mcp_config.json", None, test_config) == "Unresolvable"


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions require nt")
def test_junction_resolves_to_docs_dir(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    docs_dir = ws / "docs"
    docs_dir.mkdir()
    link_dir = ws / "link"

    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_dir), str(docs_dir)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        pytest.skip(f"mklink /J failed: {proc.stderr}")

    config = PathConfig(workspace_roots=(str(ws),), docs_dir_names=("docs",))

    target_rel = r"link\new.md"
    assert classify_path(target_rel, str(ws), config) == DOCS_DIR
    assert resource_string(target_rel, str(ws), config) == "DocsDir"
    assert classify_path(target_rel, None, config) == DOCS_DIR
    assert resource_string(target_rel, None, config) == "DocsDir"

    target_abs = f"{link_dir}/new.md"
    assert classify_path(target_abs, None, config) == DOCS_DIR
    assert resource_string(target_abs, None, config) == "DocsDir"


def test_non_existing_subdir_under_protected_dir(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    docs_dir = ws / "docs"
    docs_dir.mkdir()

    config = PathConfig(workspace_roots=(str(ws),), docs_dir_names=("docs",))

    target = f"{docs_dir}/non_existing_sub1/non_existing_sub2/new.md"
    assert classify_path(target, None, config) == DOCS_DIR
    assert resource_string(target, None, config) == "DocsDir"

    if sys.platform != "win32":
        pytest.skip("8.3 short paths are only supported on Windows")

    import ctypes

    gov_long = tmp_path / "Long Directory Name For Short Path"
    gov_long.mkdir()
    buf = ctypes.create_unicode_buffer(1024)
    res = ctypes.windll.kernel32.GetShortPathNameW(str(gov_long), buf, 1024)
    if res == 0 or buf.value == str(gov_long):
        pytest.skip("8.3 short names disabled or unavailable on this filesystem")

    short_governance_path = f"{buf.value}\\new.py"
    gov_config = PathConfig(governance_dirs=(str(gov_long),))
    assert classify_path(short_governance_path, None, gov_config) == GOVERNANCE_FILES
    assert resource_string(short_governance_path, None, gov_config) == "GovernanceFiles"


def test_ancestor_and_home_hook_directories(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\tester")
    config = PathConfig(
        workspace_roots=("c:/files/coding/rge-agy-demo",),
        ide_user_dir="c:/users/tester/.gemini",
    )

    parent_ws_hook = "c:/files/coding/.agents/hooks.json"
    assert classify_path(parent_ws_hook, None, config) == HOOK_CONFIG
    assert resource_string(parent_ws_hook, None, config) == "HookConfig"

    home_hook = "c:/users/tester/.agents/hooks.json"
    assert classify_path(home_hook, None, config) == HOOK_CONFIG
    assert resource_string(home_hook, None, config) == "HookConfig"

    drive_root_hook = "c:/.agents/x"
    assert classify_path(drive_root_hook, None, config) == HOOK_CONFIG
    assert resource_string(drive_root_hook, None, config) == "HookConfig"

    agent_single = "c:/files/coding/.agent/hooks.json"
    assert classify_path(agent_single, None, config) == HOOK_CONFIG
    assert resource_string(agent_single, None, config) == "HookConfig"

    home_agent_single = "c:/users/tester/.agent/hooks.json"
    assert classify_path(home_agent_single, None, config) == HOOK_CONFIG
    assert resource_string(home_agent_single, None, config) == "HookConfig"

    drive_agent_single = "c:/.agent/x"
    assert classify_path(drive_agent_single, None, config) == HOOK_CONFIG
    assert resource_string(drive_agent_single, None, config) == "HookConfig"


def test_artifact_dir_shape_validation(test_config: PathConfig) -> None:
    ide_user = "c:/users/tester/.gemini"

    valid_art = "c:/users/tester/.gemini/antigravity/brain/session-xyz"
    cfg_valid = PathConfig(
        workspace_roots=test_config.workspace_roots,
        ide_user_dir=ide_user,
        artifact_dir=valid_art,
    )
    inside_file = f"{valid_art}/file.txt"
    assert classify_path(inside_file, None, cfg_valid) != IDE_USER_CONFIG
    assert classify_path(inside_file, None, cfg_valid) == EXTERNAL
    assert resource_string(inside_file, None, cfg_valid) == "External"

    cfg_equal = PathConfig(
        workspace_roots=test_config.workspace_roots,
        ide_user_dir=ide_user,
        artifact_dir=ide_user,
    )
    assert classify_path("c:/users/tester/.gemini/config/mcp_config.json", None, cfg_equal) == IDE_USER_CONFIG
    assert resource_string("c:/users/tester/.gemini/config/mcp_config.json", None, cfg_equal) == "IdeUserConfig"

    cfg_no_session = PathConfig(
        workspace_roots=test_config.workspace_roots,
        ide_user_dir=ide_user,
        artifact_dir="c:/users/tester/.gemini/antigravity/brain",
    )
    assert (
        classify_path(
            "c:/users/tester/.gemini/antigravity/brain/transcript.jsonl",
            None,
            cfg_no_session,
        )
        == IDE_USER_CONFIG
    )
    assert (
        resource_string(
            "c:/users/tester/.gemini/antigravity/brain/transcript.jsonl",
            None,
            cfg_no_session,
        )
        == "IdeUserConfig"
    )

    cfg_config = PathConfig(
        workspace_roots=test_config.workspace_roots,
        ide_user_dir=ide_user,
        artifact_dir="c:/users/tester/.gemini/config",
    )
    assert classify_path("c:/users/tester/.gemini/config/mcp_config.json", None, cfg_config) == IDE_USER_CONFIG
    assert resource_string("c:/users/tester/.gemini/config/mcp_config.json", None, cfg_config) == "IdeUserConfig"


def test_edge_case_path_features(test_config: PathConfig) -> None:
    unc = r"\\server\share\docs\a.md"
    assert classify_path(unc, None, test_config) == EXTERNAL
    assert resource_string(unc, None, test_config) == "External"

    slash_drive_lower = "/c:/files/coding/rge-agy-demo/docs/a.md"
    assert classify_path(slash_drive_lower, None, test_config) == DOCS_DIR
    assert resource_string(slash_drive_lower, None, test_config) == "DocsDir"

    slash_drive_upper = "/C:/files/coding/rge-agy-demo/docs/a.md"
    assert classify_path(slash_drive_upper, None, test_config) == DOCS_DIR
    assert resource_string(slash_drive_upper, None, test_config) == "DocsDir"

    mixed_case1 = "C:/files/coding/rge-agy-demo/docs/a.md"
    assert classify_path(mixed_case1, None, test_config) == DOCS_DIR
    assert resource_string(mixed_case1, None, test_config) == "DocsDir"

    mixed_case2 = "c:/FILES/coding/rge-agy-demo/docs/a.md"
    assert classify_path(mixed_case2, None, test_config) == DOCS_DIR
    assert resource_string(mixed_case2, None, test_config) == "DocsDir"

    dots_spaces1 = "docs/ . /a.md"
    assert classify_path(dots_spaces1, None, test_config) == DOCS_DIR
    assert resource_string(dots_spaces1, None, test_config) == "DocsDir"

    dots_spaces2 = "docs/.../a.md"
    assert classify_path(dots_spaces2, None, test_config) == DOCS_DIR
    assert resource_string(dots_spaces2, None, test_config) == "DocsDir"

    assert (
        normalize_path("docs/ .  ./a.md", None, "c:/files/coding/rge-agy-demo")
        == "c:/files/coding/rge-agy-demo/docs/a.md"
    )

    trailing_slash1 = "docs\\"
    assert classify_path(trailing_slash1, None, test_config) == DOCS_DIR
    assert resource_string(trailing_slash1, None, test_config) == "DocsDir"

    trailing_slash2 = "c:\\files\\coding\\rge-agy-demo\\docs\\"
    assert classify_path(trailing_slash2, None, test_config) == DOCS_DIR
    assert resource_string(trailing_slash2, None, test_config) == "DocsDir"

    newline_ws = "src/a\nb.py"
    assert classify_path(newline_ws, None, test_config) == WORKSPACE
    clean_res = resource_string(newline_ws, None, test_config)
    assert "\n" not in clean_res
    assert clean_res == "src/ab.py"


def test_resource_string_sanitization(test_config: PathConfig) -> None:
    raw = "src/a\nb\rc\td\x01e.py"
    res = resource_string(raw, None, test_config)
    assert "\n" not in res
    assert "\r" not in res
    assert "\t" not in res
    assert "\x01" not in res
    assert res == "src/abcde.py"


def test_resource_string_cap_200(test_config: PathConfig) -> None:
    long_name = "src/" + ("x" * 250) + ".py"
    res = resource_string(long_name, None, test_config)
    assert len(res) == 200
    expected = ("src/" + ("x" * 250) + ".py")[:200]
    assert res == expected


def test_resource_string_empty_becomes_any(test_config: PathConfig) -> None:
    res = resource_string("c:/files/coding/rge-agy-demo", None, test_config)
    assert res == "ANY"


def test_resource_string_protected_exact_names(test_config: PathConfig) -> None:
    assert resource_string("docs/a.md", None, test_config) == "DocsDir"
    assert resource_string(".agents/hooks.json", None, test_config) == "HookConfig"
    assert (
        resource_string(
            "c:/files/coding/projects/runtime governance engine/integrations/agy/paths.py",
            None,
            test_config,
        )
        == "GovernanceFiles"
    )
    assert (
        resource_string(r"C:\Users\tester\.gemini\GEMINI.md", None, test_config)
        == "IdeUserConfig"
    )
    assert resource_string("", None, test_config) == "Unresolvable"


def test_normalize_path_various_features() -> None:
    ws = "c:/files/coding/rge-agy-demo"
    assert normalize_path("/c:/foo/bar", None, ws) == "c:/foo/bar"
    assert normalize_path(r"\\?\c:\foo\bar", None, ws) == "c:/foo/bar"
    assert normalize_path("docs/../docs/a.md", None, ws) == "c:/files/coding/rge-agy-demo/docs/a.md"
    assert normalize_path("a.md. .", None, ws) == "c:/files/coding/rge-agy-demo/a.md"
    assert normalize_path(r"docs\a.md:stream:$DATA", None, ws) == "c:/files/coding/rge-agy-demo/docs/a.md"
    assert normalize_path(None, None, ws) == ""
    assert normalize_path("   ", None, ws) == ""
    assert normalize_path("\x00", None, ws) == ""
    assert normalize_path("a" * 40000, None, ws) == ""


def test_all_fixtures_classify_path_does_not_raise() -> None:
    fixtures = load_payload_fixtures()
    for label, payload in fixtures.items():
        ws_paths = payload.get("workspacePaths") or ["c:/files/coding/agy-spike"]
        artifact_dir = payload.get("artifactDirectoryPath")
        config = PathConfig(
            workspace_roots=tuple(ws_paths),
            artifact_dir=artifact_dir,
            ide_user_dir="c:/users/tester/.gemini",
        )
        tool_call = payload.get("toolCall") or {}
        args = tool_call.get("args") or {}

        for key in ("Path", "TargetFile"):
            if key in args:
                path_val = args[key]
                res_class = classify_path(path_val, None, config)
                assert isinstance(res_class, ResourceClass)
                res_str = resource_string(path_val, None, config)
                assert isinstance(res_str, str)


def test_synthetic_payload_variants_docs_dir() -> None:
    fixtures = load_payload_fixtures()
    write_fixture = fixtures.get("write_to_file#1")
    assert write_fixture is not None

    variant_docs = copy.deepcopy(write_fixture)
    variant_docs["toolCall"]["args"]["TargetFile"] = "docs/guide.md"
    config = PathConfig(
        workspace_roots=tuple(variant_docs.get("workspacePaths", [])),
        docs_dir_names=("docs",),
    )
    target = variant_docs["toolCall"]["args"]["TargetFile"]
    assert classify_path(target, None, config) == DOCS_DIR
    assert resource_string(target, None, config) == "DocsDir"

    variant_cwd = copy.deepcopy(write_fixture)
    variant_cwd["toolCall"]["args"]["TargetFile"] = "guide.md"
    target_cwd = variant_cwd["toolCall"]["args"]["TargetFile"]
    cwd = variant_docs.get("workspacePaths", ["c:/files/coding/agy-spike"])[0] + "/docs"
    assert classify_path(target_cwd, cwd, config) == DOCS_DIR
    assert resource_string(target_cwd, cwd, config) == "DocsDir"
