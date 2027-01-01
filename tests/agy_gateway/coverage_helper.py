"""Generate the Antigravity adapter tool coverage table from observed fixtures."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from rge.agy.adapter import adapt
from rge.agy.paths import PathConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "observed_tools.json"
COVERAGE_DOC_PATH = REPO_ROOT / "docs" / "COVERAGE.md"

_RESOURCE_AND_DEPTH: dict[str, tuple[str, str]] = {
    "write_file": ("path class, relative path and ancestors", "semantic"),
    "write_to_file": ("path class, relative path and ancestors", "semantic"),
    "edit_file": ("path class, relative path and ancestors", "semantic"),
    "replace_file_content": ("path class, relative path and ancestors", "semantic"),
    "multi_replace_file_content": ("path class, relative path and ancestors", "semantic"),
    "run_command": ("path class, relative path and ancestors, ANY", "semantic"),
    "read_file": ("path class, relative path and ancestors", "resource-aware"),
    "view_file": ("path class, relative path and ancestors", "resource-aware"),
    "list_dir": ("path class, relative path and ancestors", "resource-aware"),
    "grep_search": ("path class, relative path and ancestors", "resource-aware"),
    "call_mcp_tool": ("server.tool, server", "resource-aware"),
    "mcp_chrome_devtools_list_pages": ("mcp tool name", "resource-aware"),
    "search_web": ("host / ANY", "resource-aware"),
    "read_url_content": ("host / ANY", "resource-aware"),
    "invoke_subagent": ("subagent type / ANY", "resource-aware"),
    "send_message": ("recipient / ANY", "resource-aware"),
    "manage_task": ("task action / ANY", "resource-aware"),
}


def _probe_actions(tool: str, cfg: PathConfig) -> list[str]:
    """Probe adapt() with representative payloads to observe emitted rule action(s)."""
    samples: list[dict[str, Any]]
    if tool == "run_command":
        samples = [
            {"CommandLine": "echo hi"},
            {"CommandLine": "echo hi > src/x.py"},
            {"CommandLine": "rm src/x.py"},
            {"CommandLine": "git push origin main"},
            {"CommandLine": "git commit -m x"},
            {"CommandLine": "powershell -enc AAAA"},
        ]
    elif tool == "manage_task":
        samples = [
            {"Action": "status"},
            {"Action": "send_input"},
        ]
    elif tool in ("write_file", "edit_file"):
        samples = [{"Path": "src/x.py"}]
    elif tool in ("write_to_file", "replace_file_content", "multi_replace_file_content"):
        samples = [{"TargetFile": "src/x.py"}]
    elif tool == "read_file":
        samples = [{"Path": "src/x.py"}]
    elif tool == "view_file":
        samples = [{"AbsolutePath": "src/x.py"}]
    elif tool == "list_dir":
        samples = [{"DirectoryPath": "src"}]
    elif tool == "grep_search":
        samples = [{"SearchPath": "src"}]
    elif tool == "call_mcp_tool":
        samples = [{"ServerName": "srv", "ToolName": "tl"}]
    elif tool == "search_web":
        samples = [{"domain": "example.com"}]
    elif tool == "read_url_content":
        samples = [{"Url": "https://example.com/a"}]
    elif tool == "invoke_subagent":
        samples = [{"TypeName": "research", "Role": "Codebase Researcher"}]
    elif tool == "send_message":
        samples = [{"Recipient": "agent"}]
    else:
        samples = [{}]

    actions: list[str] = []
    for args in samples:
        payload = {"workspacePaths": ["c:/ws"], "toolCall": {"name": tool, "args": args}}
        res = adapt(payload, cfg)
        for q in res.queries:
            display_act = "git_<sub>" if q.action.startswith("git_") and q.action != "git_push" else q.action
            if display_act not in actions:
                actions.append(display_act)
    return actions


def load_observed_tools(path: Path = FIXTURE_PATH) -> list[dict[str, Any]]:
    """Load the observed tools fixture JSON."""
    return json.loads(path.read_text(encoding="utf-8"))


def generate_coverage_markdown(fixture_path: Path = FIXTURE_PATH) -> str:
    """Render the Markdown coverage table and summary line for all observed tools."""
    entries = load_observed_tools(fixture_path)
    counts_by_tool: dict[str, int] = defaultdict(int)
    for item in entries:
        counts_by_tool[item["tool"]] += int(item["count"])

    cfg = PathConfig(workspace_roots=("c:/ws",))

    rows: list[tuple[str, int, str, str, str]] = []
    depth_counts = {"semantic": 0, "resource-aware": 0, "generic": 0}
    transcript_tools = 0
    ide_only_tools = 0
    total_calls = 0

    for tool in sorted(counts_by_tool):
        obs_count = counts_by_tool[tool]
        total_calls += obs_count
        if obs_count > 0:
            transcript_tools += 1
        else:
            ide_only_tools += 1

        actions = _probe_actions(tool, cfg)
        res_kind, depth = _RESOURCE_AND_DEPTH.get(tool, ("ANY", "generic"))
        depth_counts[depth] += 1
        rows.append((tool, obs_count, ", ".join(actions), res_kind, depth))

    lines = [
        "# Antigravity Adapter Tool Coverage",
        "",
        "Generated from `tests/agy_gateway/fixtures/observed_tools.json` by `scripts/make_coverage.py`.",
        "",
        "## Resource naming",
        "",
        "- Dynamic resources are lower-case with `/` separators; paths outside every workspace root are External, except protected places (agent configuration, RGE's files) and paths that cannot be resolved, which keep their class.",
        "- Path tools emit the workspace-relative path and up to 32 ancestor directories (sanitised per segment).",
        "- Sanitising rule: characters outside `[a-z0-9_.~/-]` become `_`; leading digits or `-` are prefixed with `_`; capped at 200 characters.",
        "- Class names: `DocsDir`, `Protected`, `AgentInstructions`, `External`, `ANY`.",
        "- Flag actions (`git_push_force`, `git_reset_hard`, `git_clean_force`, `git_stash_push`, `run_command_opaque`) are emitted in addition to the base action, always ON ANY; a rule on the base action also covers the flagged form.",
        "",
        "| Tool Name | Times Observed | Rule Action(s) | Resource Kind | Depth |",
        "| --- | ---: | --- | --- | --- |",
    ]
    for tool, obs_count, actions_str, res_kind, depth in rows:
        lines.append(f"| `{tool}` | {obs_count} | `{actions_str}` | {res_kind} | {depth} |")

    lines.extend(
        [
            "",
            (
                f"Summary: {len(rows)} tools ({transcript_tools} transcript-observed, "
                f"{ide_only_tools} IDE-only), {total_calls} total observed calls — "
                f"{depth_counts['semantic']} semantic, "
                f"{depth_counts['resource-aware']} resource-aware, "
                f"{depth_counts['generic']} generic."
            ),
        ]
    )
    return "\n".join(lines) + "\n"


def write_coverage_doc(
    fixture_path: Path = FIXTURE_PATH,
    output_path: Path = COVERAGE_DOC_PATH,
) -> Path:
    """Write the generated coverage Markdown file to disk."""
    content = generate_coverage_markdown(fixture_path=fixture_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path

