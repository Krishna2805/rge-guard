# Antigravity Adapter Tool Coverage

Generated from `tests/agy_gateway/fixtures/observed_tools.json` by `scripts/make_coverage.py`.

## Resource naming

- Dynamic resources are lower-case with `/` separators; paths outside every workspace root are External, except protected places (agent configuration, RGE's files) and paths that cannot be resolved, which keep their class.
- Path tools emit the workspace-relative path and up to 32 ancestor directories (sanitised per segment).
- Sanitising rule: characters outside `[a-z0-9_.~/-]` become `_`; leading digits or `-` are prefixed with `_`; capped at 200 characters.
- Class names: `DocsDir`, `Protected`, `AgentInstructions`, `External`, `ANY`.
- Flag actions (`git_push_force`, `git_reset_hard`, `git_clean_force`, `git_stash_push`, `run_command_opaque`) are emitted in addition to the base action, always ON ANY; a rule on the base action also covers the flagged form.

| Tool Name | Times Observed | Rule Action(s) | Resource Kind | Depth |
| --- | ---: | --- | --- | --- |
| `ask_permission` | 1 | `ask_permission` | ANY | generic |
| `ask_question` | 19 | `ask_question` | ANY | generic |
| `browser_subagent` | 32 | `browser_subagent` | ANY | generic |
| `call_mcp_tool` | 2 | `mcp_call` | server.tool, server | resource-aware |
| `define_subagent` | 0 | `define_subagent` | ANY | generic |
| `edit_file` | 145 | `write_file` | path class, relative path and ancestors | semantic |
| `generate_image` | 0 | `generate_image` | ANY | generic |
| `grep_search` | 1556 | `search_files` | path class, relative path and ancestors | resource-aware |
| `invoke_subagent` | 1 | `invoke_subagent` | subagent type / ANY | resource-aware |
| `list_dir` | 1091 | `list_dir` | path class, relative path and ancestors | resource-aware |
| `list_permissions` | 1 | `list_permissions` | ANY | generic |
| `list_plugin_accounts` | 0 | `list_plugin_accounts` | ANY | generic |
| `list_resources` | 0 | `list_resources` | ANY | generic |
| `manage_subagents` | 0 | `manage_subagents` | ANY | generic |
| `manage_task` | 1453 | `manage_task, send_input` | task action / ANY | resource-aware |
| `mcp_chrome_devtools_list_pages` | 1 | `mcp_call` | mcp tool name | resource-aware |
| `multi_replace_file_content` | 120 | `write_file` | path class, relative path and ancestors | semantic |
| `read_file` | 935 | `read_file` | path class, relative path and ancestors | resource-aware |
| `read_resource` | 0 | `read_resource` | ANY | generic |
| `read_url_content` | 36 | `read_url_content` | host / ANY | resource-aware |
| `replace_file_content` | 1956 | `write_file` | path class, relative path and ancestors | semantic |
| `run_command` | 11853 | `run_command, write_file, delete_file, git_push, git_<sub>, run_command_opaque` | path class, relative path and ancestors, ANY | semantic |
| `schedule` | 167 | `schedule` | ANY | generic |
| `search_marketplace` | 0 | `search_marketplace` | ANY | generic |
| `search_web` | 229 | `search_web` | host / ANY | resource-aware |
| `send_message` | 1 | `send_message` | recipient / ANY | resource-aware |
| `view_file` | 9994 | `read_file` | path class, relative path and ancestors | resource-aware |
| `write_file` | 236 | `write_file` | path class, relative path and ancestors | semantic |
| `write_to_file` | 1981 | `write_file` | path class, relative path and ancestors | semantic |

Summary: 29 tools (22 transcript-observed, 7 IDE-only), 31810 total observed calls — 6 semantic, 11 resource-aware, 12 generic.
