from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


from rge.agy.adapter import AdaptResult, Query, adapt
from rge.agy.paths import PathConfig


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


def make_config(payload: dict[str, Any]) -> PathConfig:
    repo_root = Path(__file__).resolve().parents[2]
    return PathConfig(
        workspace_roots=("c:/files/coding/rge-agy-demo",),
        docs_dir_names=("docs",),
        hook_dirs=("c:/files/coding/rge-agy-hook",),
        governance_dirs=(str(repo_root / "src" / "rge" / "agy"),),
        ide_user_dir="c:/users/tester/.gemini",
        artifact_dir=payload.get(
            "artifactDirectoryPath",
            "c:/users/tester/.gemini/antigravity/brain/57eb3618-40bc-4340-8e37-d6d9b128569c",
        ),
    )


def test_write_tools_path_classification() -> None:
    fixtures = load_payload_fixtures()

    p_wf = copy.deepcopy(fixtures["write_file#1"])
    p_wf["toolCall"]["args"]["Path"] = "docs/a.md"
    cfg = make_config(p_wf)
    res = adapt(p_wf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
    )

    p_ef = copy.deepcopy(fixtures["edit_file#1"])
    p_ef["toolCall"]["args"]["Path"] = "c:/files/coding/rge-agy-demo/docs/sub/readme.txt"
    cfg = make_config(p_ef)
    res = adapt(p_ef, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/sub/readme.txt", "docs/sub/readme.txt"),
        Query("write_file", "docs/sub", "docs/sub"),
        Query("write_file", "docs", "docs"),
    )

    p_wtf = copy.deepcopy(fixtures["write_to_file#1"])
    p_wtf["toolCall"]["args"]["TargetFile"] = "docs/manual.md"
    cfg = make_config(p_wtf)
    res = adapt(p_wtf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/manual.md", "docs/manual.md"),
        Query("write_file", "docs", "docs"),
    )

    p_wf["toolCall"]["args"]["Path"] = "src/main.py"
    res = adapt(p_wf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/main.py", "src/main.py"),
        Query("write_file", "src", "src"),
    )

    p_ef["toolCall"]["args"]["Path"] = "src/utils/helpers.py"
    res = adapt(p_ef, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/utils/helpers.py", "src/utils/helpers.py"),
        Query("write_file", "src/utils", "src/utils"),
        Query("write_file", "src", "src"),
    )

    p_wtf["toolCall"]["args"]["TargetFile"] = "c:/files/coding/rge-agy-demo/src/index.js"
    res = adapt(p_wtf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/index.js", "src/index.js"),
        Query("write_file", "src", "src"),
    )

    p_wf["toolCall"]["args"]["Path"] = ".agents/hooks.json"
    res = adapt(p_wf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "Protected", "HookConfig"),
        Query("write_file", ".agents/hooks.json", ".agents/hooks.json"),
        Query("write_file", ".agents", ".agents"),
    )

    p_wtf["toolCall"]["args"]["TargetFile"] = "c:/files/coding/rge-agy-demo/.agents/config.json"
    res = adapt(p_wtf, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "Protected", "HookConfig"),
        Query("write_file", ".agents/config.json", ".agents/config.json"),
        Query("write_file", ".agents", ".agents"),
    )

    p_wf["toolCall"]["args"]["Path"] = "c:/users/tester/.gemini/settings.json"
    res = adapt(p_wf, cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("write_file", "Protected", "IdeUserConfig"),)

    art_dir = p_wf["artifactDirectoryPath"]
    p_wf["toolCall"]["args"]["Path"] = f"{art_dir}/scratch/out.txt"
    res = adapt(p_wf, cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("write_file", "External", "External"),)


def test_write_tool_missing_path_key() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["write_file#1"])
    p["toolCall"]["args"] = {"Content": "no path key"}
    cfg = make_config(p)
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("write_file", "Protected", "unresolvable"),)


def test_read_file_fixture_and_docs_read() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["read_file#1"])
    cfg = make_config(p)
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("read_file", "External", "External"),)

    p["toolCall"]["args"]["Path"] = "c:/files/coding/rge-agy-demo/docs/a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("read_file", "DocsDir", "DocsDir"),
        Query("read_file", "docs/a.md", "docs/a.md"),
        Query("read_file", "docs", "docs"),
    )


def test_move_remove_chain_fixture() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#move_remove_chain"])
    cfg = make_config(p)
    res = adapt(p, cfg)
    assert res.kind == "governed"
    # V1c: Move-Item writes its destination and deletes its source; New-Item writes its path
    assert res.queries == (
        Query("write_file", "scratch/b.txt", "scratch/b.txt"),
        Query("write_file", "scratch", "scratch"),
        Query("delete_file", "scratch/a.txt", "scratch/a.txt"),
        Query("delete_file", "scratch", "scratch"),
        Query("delete_file", "scratch/b.txt", "scratch/b.txt"),
        Query("write_file", "scratch2", "scratch2"),
        Query("run_command", "ANY", "ANY"),
    )


def test_delete_docs_and_multi_target() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = "rm docs/a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/a.md", "docs/a.md"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = "Remove-Item docs\\sub\\file.txt -Force"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/sub/file.txt", "docs/sub/file.txt"),
        Query("delete_file", "docs/sub", "docs/sub"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = "Remove-Item a.txt, b.txt"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    # V1c: every delete operand counts (before: further operands only when docs or protected)
    assert res.queries == (
        Query("delete_file", "a.txt", "a.txt"),
        Query("delete_file", "b.txt", "b.txt"),
        Query("run_command", "ANY", "ANY"),
    )


def test_redirects() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    for cmd in (
        r"echo hi > docs\a.md",
        r"echo hi >> docs\a.md",
        r"echo hi >docs\a.md",
    ):
        p["toolCall"]["args"]["CommandLine"] = cmd
        res = adapt(p, cfg)
        assert res.kind == "governed"
        assert res.queries == (
            Query("write_file", "DocsDir", "DocsDir"),
            Query("write_file", "docs/a.md", "docs/a.md"),
            Query("write_file", "docs", "docs"),
            Query("run_command", "ANY", "ANY"),
        )

    p["toolCall"]["args"]["CommandLine"] = r"echo hi > src\a.txt"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/a.txt", "src/a.txt"),
        Query("write_file", "src", "src"),
        Query("run_command", "ANY", "ANY"),
    )


def test_protected_mentions_in_non_read_commands() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = 'python -c "open(\'docs/a.md\',\'w\').write(\'x\')"'
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"Set-Content docs\a.md hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"Copy-Item src\a.txt docs\b.txt"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/b.txt", "docs/b.txt"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )


def test_read_verbs_produce_no_query() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    for cmd in (
        r"Get-Content docs\a.md",
        r"cat .agents\hooks.json",
        r'Get-ChildItem C:\Users\tester\.gemini\ -Recurse -Filter "*browser*"',
    ):
        p["toolCall"]["args"]["CommandLine"] = cmd
        res = adapt(p, cfg)
        assert res.kind == "governed"
        assert res.queries == (Query("run_command", "ANY", "ANY"),)

    p["toolCall"]["args"]["CommandLine"] = r"git status"
    res_git = adapt(p, cfg)
    assert res_git.kind == "governed"
    assert res_git.queries == (
        Query("git_status", "ANY", "git status"),
        Query("run_command", "ANY", "ANY"),
    )

    p5 = copy.deepcopy(fixtures["run_command#5"])
    res5 = adapt(p5, make_config(p5))
    assert res5.kind == "governed"
    assert res5.queries == (Query("run_command", "ANY", "ANY"),)


def test_git_push() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    for cmd in (
        "git push origin main",
        "git -C src push",
        "git.exe push --force",
        "echo a; git push",
    ):
        p["toolCall"]["args"]["CommandLine"] = cmd
        res = adapt(p, cfg)
        assert res.kind == "governed"
        assert Query("git_push", "ANY", "git push") in res.queries


def test_chained_statements() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = r"Remove-Item x.txt; Set-Content docs\a.md hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "x.txt", "x.txt"),
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )


def test_quoted_separators_not_split() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = 'echo "a;b" > src\\x.txt'
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/x.txt", "src/x.txt"),
        Query("write_file", "src", "src"),
        Query("run_command", "ANY", "ANY"),
    )


def test_log_only_and_unknown_tools() -> None:
    fixtures = load_payload_fixtures()

    expected_by_label = {
        "manage_task#1": (Query("manage_task", "kill", "kill"),),
        "invoke_subagent#1": (Query("invoke_subagent", "browser", "browser"),),
        "call_mcp_tool#1": (
            Query("mcp_call", "mini.touch_marker", "mini.touch_marker"),
            Query("mcp_call", "mini", "mini"),
        ),
        "mcp_chrome_devtools_list_pages#1": (
            Query("mcp_call", "chrome_devtools_list_pages", "chrome_devtools_list_pages"),
        ),
        "send_message#1": (
            Query("send_message", "a28e2a95-8da1-4e79-aa7e-31121fc70ba7", "a28e2a95-8da1-4e79-aa7e-31121fc70ba7"),
        ),
    }
    for label, exp_queries in expected_by_label.items():
        p = copy.deepcopy(fixtures[label])
        res = adapt(p, make_config(p))
        assert res.kind == "governed"
        assert res.queries == exp_queries

    p_unk = copy.deepcopy(fixtures["write_file#1"])
    p_unk["toolCall"]["name"] = "frobnicate"
    p_unk["toolCall"]["args"] = {"key": "val"}
    res = adapt(p_unk, make_config(p_unk))
    assert res.kind == "governed"
    assert res.queries == (Query("frobnicate", "ANY", "ANY"),)


def test_summary_redacts_sensitive_values() -> None:
    fixtures = load_payload_fixtures()
    sentinel = "SENTINEL_SECRET_TOKEN_12345"

    p_wf = copy.deepcopy(fixtures["write_file#1"])
    p_wf["toolCall"]["args"]["Content"] = sentinel
    p_wf["lastUserInput"] = sentinel
    res = adapt(p_wf, make_config(p_wf))
    assert sentinel not in res.summary

    p_ef = copy.deepcopy(fixtures["edit_file#1"])
    p_ef["toolCall"]["args"]["Replacement"] = sentinel
    p_ef["toolCall"]["args"]["Target"] = sentinel
    res = adapt(p_ef, make_config(p_ef))
    assert sentinel not in res.summary

    p_wtf = copy.deepcopy(fixtures["write_to_file#1"])
    p_wtf["toolCall"]["args"]["CodeContent"] = sentinel
    res = adapt(p_wtf, make_config(p_wtf))
    assert sentinel not in res.summary

    p_sub = copy.deepcopy(fixtures["invoke_subagent#1"])
    p_sub["toolCall"]["args"]["Prompt"] = sentinel
    res = adapt(p_sub, make_config(p_sub))
    assert sentinel not in res.summary

    p_msg = copy.deepcopy(fixtures["send_message#1"])
    p_msg["toolCall"]["args"]["Message"] = sentinel
    res = adapt(p_msg, make_config(p_msg))
    assert sentinel not in res.summary


def test_adapt_never_raises() -> None:
    cfg = PathConfig(workspace_roots=("c:/files/coding/rge-agy-demo",))

    malformed_inputs: list[Any] = [
        {},
        {"toolCall": None},
        {"toolCall": {"name": "write_file", "args": None}},
        {"toolCall": {"name": "write_file", "args": ["item1", "item2"]}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": None}}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": 42}}},
    ]

    for item in malformed_inputs:
        res = adapt(item, cfg)
        assert isinstance(res, AdaptResult)
        assert res.kind == "governed"
        assert res.queries == (Query("write_file", "Protected", "adapter-error"),)


def test_f1_multi_target_delete_protection() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    for cmd, first_queries in (
        (r"Remove-Item a.txt, docs\b.md", (Query("delete_file", "a.txt", "a.txt"),)),
        (r"rm a.txt docs\b.md", (Query("delete_file", "a.txt", "a.txt"),)),
        (
            r"Remove-Item -Path src\a.txt, docs\b.md",
            (Query("delete_file", "src/a.txt", "src/a.txt"), Query("delete_file", "src", "src")),
        ),
    ):
        p["toolCall"]["args"]["CommandLine"] = cmd
        res = adapt(p, cfg)
        assert res.kind == "governed"
        assert res.queries == (
            *first_queries,
            Query("delete_file", "DocsDir", "DocsDir"),
            Query("delete_file", "docs/b.md", "docs/b.md"),
            Query("delete_file", "docs", "docs"),
            Query("run_command", "ANY", "ANY"),
        )

    p["toolCall"]["args"]["CommandLine"] = "Remove-Item a.txt, b.txt"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    # V1c: every delete operand counts (before: further operands only when docs or protected)
    assert res.queries == (
        Query("delete_file", "a.txt", "a.txt"),
        Query("delete_file", "b.txt", "b.txt"),
        Query("run_command", "ANY", "ANY"),
    )


def test_f2_directory_changes_inside_one_command() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = r"cd docs; Set-Content a.md hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"cd docs; echo hi > a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"Set-Location docs\sub; Remove-Item x.txt"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/sub/x.txt", "docs/sub/x.txt"),
        Query("delete_file", "docs/sub", "docs/sub"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    # V1c: Set-Content writes its target (cd and popd are still tracked)
    p["toolCall"]["args"]["CommandLine"] = r"cd src; Set-Content a.md hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/a.md", "src/a.md"),
        Query("write_file", "src", "src"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"pushd docs; popd; Set-Content a.md hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "a.md", "a.md"),
        Query("run_command", "ANY", "ANY"),
    )


def test_b3_write_cmdlet_protected_mentions() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = r"Set-Content -Value hi -Path docs\a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"Out-File -InputObject x -FilePath docs\a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"Add-Content -Value x -Path .agents\hooks.json"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "Protected", "HookConfig"),
        Query("write_file", ".agents/hooks.json", ".agents/hooks.json"),
        Query("write_file", ".agents", ".agents"),
        Query("run_command", "ANY", "ANY"),
    )

    # V1c: Set-Content writes its target
    p["toolCall"]["args"]["CommandLine"] = r"Set-Content -Path src\a.txt -Value hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "src/a.txt", "src/a.txt"),
        Query("write_file", "src", "src"),
        Query("run_command", "ANY", "ANY"),
    )



def test_f3_wrapper_commands() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = 'cmd /c "git push origin main"'
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("git_push", "ANY", "git push"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"cmd /c del docs\a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/a.md", "docs/a.md"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r'powershell -Command "Remove-Item docs\a.md"'
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/a.md", "docs/a.md"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = 'pwsh -c "git push"'
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("git_push", "ANY", "git push"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = "bash -c 'git push'"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("git_push", "ANY", "git push"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = "& git push"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("git_push", "ANY", "git push"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = "cmd /c echo hi"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (Query("run_command", "ANY", "ANY"),)


def test_f4_cmd_style_single_letter_flags() -> None:
    fixtures = load_payload_fixtures()
    p = copy.deepcopy(fixtures["run_command#1"])
    cfg = make_config(p)

    p["toolCall"]["args"]["CommandLine"] = r"del /q /s docs\a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("delete_file", "DocsDir", "DocsDir"),
        Query("delete_file", "docs/a.md", "docs/a.md"),
        Query("delete_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

    p["toolCall"]["args"]["CommandLine"] = r"cd /d docs; echo hi > a.md"
    res = adapt(p, cfg)
    assert res.kind == "governed"
    assert res.queries == (
        Query("write_file", "DocsDir", "DocsDir"),
        Query("write_file", "docs/a.md", "docs/a.md"),
        Query("write_file", "docs", "docs"),
        Query("run_command", "ANY", "ANY"),
    )

