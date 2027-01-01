"""Antigravity tool-call adapter: maps tool calls and shell commands into AGSL policy queries."""

from __future__ import annotations

import itertools
import os
import fnmatch
import re
import time
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
import dataclasses
import functools
from urllib.parse import urlsplit

from rge.agy.item_pipeline import items_reach_a_writer
from rge.agy.paths import (
    _in_claude_folder,
    _is_switch,
    lexical_instruction,
    AGENT_INSTRUCTIONS,
    DOCS_DIR,
    EXTERNAL,
    GOVERNANCE_FILES,
    HOOK_CONFIG,
    IDE_USER_CONFIG,
    UNRESOLVABLE,
    PathConfig,
    ResourceClass,
    classify_path,
    normalize_path,
    resource_string,
)

__all__ = ["Query", "AdaptResult", "adapt", "TOOL_TABLE"]

MAX_ANCESTORS = 32


@dataclass(frozen=True)
class Query:
    action: str
    resource: str
    display: str


@dataclass(frozen=True)
class AdaptResult:
    kind: str
    queries: tuple[Query, ...]
    summary: str


TOOL_TABLE: dict[str, str] = {
    **{k: "write" for k in ("write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content")},
    "read_file": "read",
    "view_file": "read",
    "list_dir": "list_dir",
    "grep_search": "search_files",
    "run_command": "run_command",
    "call_mcp_tool": "call_mcp_tool",
    "search_web": "search_web",
    "read_url_content": "read_url_content",
    "open_browser_url": "browser_url",
    "invoke_subagent": "invoke_subagent",
    "send_message": "send_message",
    "manage_task": "manage_task",
    # terminal input step type; mirrors manage_task Action send_input
    "send_command_input": "send_input",
    # unverified command/file-changing step types; read defensively
    "shell_exec": "shell_exec",
    "delete_directory": "unverified_writer",
    "move": "unverified_writer",
}

_PATH_TOOL_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "write": ("write_file", ("Path", "TargetFile")),
    "read": ("read_file", ("Path", "AbsolutePath", "TargetFile")),
    "list_dir": ("list_dir", ("DirectoryPath", "Path")),
    "search_files": ("search_files", ("SearchPath", "Path")),
}

READ_VERBS = {
    "get-content", "gc", "cat", "type", "ls", "dir", "get-childitem", "gci",
    "select-string", "findstr", "grep", "echo", "write-host", "write-output", "set-location", "cd",
    "printf",  # prints only (redirects are classified separately)
    "[", "[[", "test", "true", "false", ":", "read",  # bash conditions
}
DELETE_VERBS = {"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"}
CD_VERBS = {"cd", "set-location", "sl", "chdir", "pushd", "push-location"}
WRAPPER_VERBS = {"cmd", "powershell", "pwsh", "bash", "sh", "zsh", "dash"}  # zsh/dash read like bash
WRAPPER_SWITCHES = {"/c", "/k", "-c", "-command", "-co", "-com", "-comm", "-comma", "-comman",
                    "/command", "/co", "/com", "/comm", "/comma", "/comman"}  # powershell /Command
_GIT_VALUE_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
    "--attr-source",
})
_GIT_MESSAGE_SUBS = frozenset({
    "commit",
    "tag",
    "stash",
    "merge",
    "notes",
    "revert",
    "cherry-pick",
})
PATH_SUBSTR_RE = re.compile(r"[a-zA-Z0-9_.~\\/-]*[\\/][a-zA-Z0-9_.~\\/-]+|[a-zA-Z]:[a-zA-Z0-9_.~\\/-]*")


def _clean_str(s: str) -> str:
    return "".join(c for c in s if ord(c) >= 32 and ord(c) != 127)


_RESOURCE_BAD_CHAR_RE = re.compile(r"[^a-z0-9_.~/-]")


def _sanitize_resource(value: str) -> str:
    cleaned = _RESOURCE_BAD_CHAR_RE.sub("_", value.lower())
    if cleaned and (cleaned[0].isdigit() or cleaned[0] == "-"):
        cleaned = "_" + cleaned
    return cleaned[:200]


def _sanitize_action(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]", "_", name.lower())
    if not cleaned or not ("a" <= cleaned[0] <= "z" or cleaned[0] == "_"):
        return "unknown_tool"
    return cleaned


def _is_flag(tok: str) -> bool:
    return tok.startswith("-") or (len(tok) == 2 and tok[0] == "/" and tok[1].isalpha())


def _exe_basename(token: str) -> str:
    raw = token.strip('"\'')
    base = raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _is_encoded_command_switch(tok: str) -> bool:
    low = tok.strip('"\'').lower()
    if low.startswith("/"):  # powershell.exe also takes /EncodedCommand and -EncodedCommand:<text>
        low = "-" + low[1:]
    low = low.split(":", 1)[0]
    if not low.startswith("-"):
        return False
    return low in ("-e", "-ec") or (len(low) >= 3 and "-encodedcommand".startswith(low))


def _is_iex_word(word: str) -> bool:
    return word in ("iex", "invoke-expression") or word.startswith(("iex(", "invoke-expression("))


# Text-only verbs treat FromBase64String as literal text, not code.
_TEXT_VERBS = frozenset({"rg", "grep", "egrep", "fgrep", "select-string", "sls", "findstr", "git", "cat", "type",
                         "get-content", "gc", "echo", "write-output", "write-host", "head", "tail", "less", "more"})


def _is_opaque_statement(verb: str, tokens: list[str], stmt: str, wrapper_idx: int | None) -> bool:
    if "frombase64string" in stmt.lower() and verb not in _TEXT_VERBS:
        inner = _strip_runner(tokens) if tokens else tokens  # the program a runner starts
        if not (inner is not tokens and inner and _exe_basename(inner[0]) in _TEXT_VERBS):
            return True
    if verb in ("powershell", "pwsh"):
        end = wrapper_idx if wrapper_idx is not None else len(tokens)
        if any(_is_encoded_command_switch(t) for t in tokens[1:end]):
            return True
    if _is_iex_word(verb):
        return True
    for idx, tok in enumerate(tokens):
        if idx > 0 and tokens[idx - 1] == "&" and _is_iex_word(_exe_basename(tok)):
            return True
        if not (tok.startswith('"') or tok.startswith("'")) and "&" in tok:
            if any(_is_iex_word(_exe_basename(part)) for part in tok.split("&")[1:]):
                return True
    return False


def _strip_git_message_tokens(tokens: list[str]) -> list[str]:
    # Drop message values for -m, short clusters ending in 'm' (e.g. -am), --message, and --message=<v>.
    # Limit: an attached short-option value such as -m"text" is not handled.
    out: list[str] = []
    skip_next = False
    after_dashdash = False
    for idx, tok in enumerate(tokens):
        if idx == 0:
            out.append(tok)
            continue
        if skip_next:
            skip_next = False
            continue
        arg = tok.strip('"\'')
        if not after_dashdash:
            if arg == "--":
                after_dashdash = True
                out.append(tok)
                continue
            if arg in ("-m", "--message") or (
                arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2 and arg.endswith("m")
            ):
                skip_next = True
                continue
            if arg.startswith("--message="):
                continue
        out.append(tok)
    return out


def _extract_git_subcommand(tokens: list[str]) -> tuple[str, list[str]] | None:
    skip = False
    for idx, tok in enumerate(tokens[1:], start=1):
        arg = tok.strip('"\'')
        if skip:
            skip = False
            continue
        if arg in _GIT_VALUE_OPTS:
            skip = True
            continue
        if arg.startswith("-") or not arg:
            continue
        return arg, [t.strip('"\'') for t in tokens[idx + 1 :]]
    return None


def _map_resource(raw: Any, cwd: str | None, config: PathConfig) -> tuple[str, str]:
    rc, rs = classify_path(raw, cwd, config), resource_string(raw, cwd, config)
    if rc == AGENT_INSTRUCTIONS:
        return "AgentInstructions", rs
    if rc in (HOOK_CONFIG, GOVERNANCE_FILES, IDE_USER_CONFIG, UNRESOLVABLE):
        return "Protected", rs
    return ("DocsDir", "DocsDir") if rc == DOCS_DIR else (("External", "External") if rc == EXTERNAL else (rs, rs))


def _resolves_outside(raw: Any, cwd: str | None, config: PathConfig) -> bool:
    from rge.agy.paths import _classify_base

    return _classify_base(raw, cwd, config) == EXTERNAL


def _workspace_rel_path(raw: Any, cwd: str | None, config: PathConfig) -> str | None:
    if not isinstance(raw, str) or "\x00" in raw or len(raw) > 32768 or not raw.strip():
        return None
    if not config.workspace_roots:
        return None
    ws_root = config.workspace_roots[0]
    norm_path = normalize_path(raw, cwd=cwd, workspace_root=ws_root)
    if not norm_path:
        return None
    p_clean = norm_path.rstrip("/")
    for ws in config.workspace_roots:
        ws_clean = ws.rstrip("/")
        if ws_clean and (p_clean == ws_clean or norm_path.startswith(ws_clean + "/")):
            return _clean_str(norm_path[len(ws):].lstrip("/"))
    return None


def _expand_path_queries(action: str, raw: Any, cwd: str | None, config: PathConfig) -> list[Query]:
    res_name, display = _map_resource(raw, cwd, config)
    rel = _workspace_rel_path(raw, cwd, config)
    if rel is None:
        if res_name == "AgentInstructions" and _resolves_outside(raw, cwd, config):
            # ext/CLAUDE.md linked outside the project is both AgentInstructions and External
            return [Query(action, res_name, display), Query(action, "External", "External")]
        return [Query(action, res_name, display)]

    queries: list[Query] = []
    if res_name in _CLASS_NAMES:
        queries.append(Query(action, res_name, display))
    if res_name == "DocsDir" and config.instruction_names and (
            (rel or "").rstrip("/").rsplit("/", 1)[-1].lower() in config.instruction_names or
            lexical_instruction(raw, cwd, config)):  # docs/CLAUDE.md and CLAUDE.md linked into docs keep both
        queries.append(Query(action, "AgentInstructions", display))

    parts = [_sanitize_resource(seg) for seg in rel.split("/") if seg]
    if not parts:
        if not queries:
            queries.append(Query(action, "ANY", "ANY"))
        return queries

    rel_norm = "/".join(parts)[:200]
    queries.append(Query(action, rel_norm, rel_norm))
    dir_count = min(len(parts) - 1, MAX_ANCESTORS)
    for depth in range(dir_count, 0, -1):
        anc = "/".join(parts[:depth])[:200]
        queries.append(Query(action, anc, anc))
    return queries


def _extract_host(raw_url: Any) -> str:
    if not isinstance(raw_url, str):
        return "ANY"
    cleaned = _clean_str(raw_url).strip()
    if not cleaned:
        return "ANY"
    try:
        parsed = urlsplit(cleaned)
        if not parsed.scheme or not parsed.netloc:
            return "ANY"
        host = parsed.hostname
    except ValueError:
        return "ANY"
    if not host or any(c.isspace() for c in host):
        return "ANY"
    return _sanitize_resource(host)


def _clean_lower_arg(args: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = args.get(key)
        if isinstance(val, str):
            cleaned = _clean_str(val).strip().lower()
            if cleaned:
                return cleaned
    return None


def _clean_resource_arg(args: dict[str, Any], *keys: str) -> str | None:
    cleaned = _clean_lower_arg(args, *keys)
    return _sanitize_resource(cleaned) if cleaned is not None else None


def _tokenize_statement(stmt: str) -> list[str]:
    tokens, current, in_quote, i, n = [], [], None, 0, len(stmt)
    while i < n:
        c = stmt[i]
        if in_quote:
            current.append(c)
            if c == in_quote and not _escaped_quote(stmt, i, in_quote):
                in_quote = None
        elif not current and stmt.startswith(("@'", '@"'), i):
            end = _here_string_end(stmt, i)
            tokens.append(stmt[i:end])
            i = end
            continue
        elif c in ('"', "'"):
            in_quote = c
            current.append(c)
        elif c.isspace():
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(c)
        i += 1
    if current:
        tokens.append("".join(current))
    return tokens


_BS_QUOTE: ContextVar[bool] = ContextVar("rge_bs_quote", default=True)


def _classify_top(cmd: str, cwd: str | None, config: PathConfig, bash: bool = False) -> list[Query]:
    """Top-level classification.

    PowerShell commands with `\\"` are classified twice: once treating `\\"` as an escaped quote (for native args)
    and once as a closing quote (PowerShell semantics).
    """
    out = _classify_shell(cmd, cwd, config, 0, bash)
    if not bash and '\\"' in cmd:
        tok = _BS_QUOTE.set(False)
        try:
            alt = _classify_shell(cmd, cwd, config, 0, bash)
        finally:
            _BS_QUOTE.reset(tok)
        # Writes/deletes appearing only under PowerShell's quote rule ask rather than deny.
        seen = set(out)
        for q in alt:
            if q in seen:
                continue
            if q.action in ("write_file", "delete_file") and q.resource in _CLASS_NAMES:
                out.append(Query("script_uninspected", "ANY",
                                 "PowerShell reads \\\" as a closing quote here; then this writes " + q.display[:80]))
            elif q.action not in ("write_file", "delete_file"):
                out.append(q)
    return list(dict.fromkeys(out))


def _escaped_quote(text: str, idx: int, quote: str) -> bool:
    """True for `\\"` inside double quotes (native arg parser) and PowerShell backtick-escaped quotes."""
    if quote != '"':
        return False
    if idx > 0 and text[idx - 1] == "`" and _DIALECT.get() == "ps":
        k, j = 0, idx - 1
        while j >= 0 and text[j] == "`":
            k += 1
            j -= 1
        if k % 2 == 1:
            return True
    if not _BS_QUOTE.get():
        return False
    n = 0
    j = idx - 1
    while j >= 0 and text[j] == "\\":
        n += 1
        j -= 1
    return n % 2 == 1


def _here_string_end(text: str, start: int) -> int:
    """Index just past a PowerShell here-string that opens at ``start`` (``@'`` or ``@"``)."""
    quote = text[start + 1]
    close = text.find("\n" + quote + "@", start + 2)
    return len(text) if close == -1 else close + 3


def _match_paren(text: str, start: int, bash: bool) -> int:
    """Index of the `)` closing the `(` at text[start], skipping quoted parts and escapes; -1 if unbalanced."""
    depth, i, n, q = 0, start, len(text), None
    while i < n:
        c = text[i]
        if q:
            if (bash and q == '"' and c == "\\") or (not bash and q == '"' and c == "`"):
                i += 2
                continue
            if c == q:
                q = None
        elif c in ("'", '"'):
            q = c
        elif (c == "\\" and bash) or (c == "`" and not bash):
            i += 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


# a double-quoted string may hold variables ("$h\.claude\x") but not `$(`: a nested command is never a value
_VALUE_ITEM = r"""(?:'(?:[^']|'')*'|"(?:[^"`$]|`.|\$(?!\())*"|-?\d[\w.]*|\$[\w:.\[\]]+|\$\{[^}]*\}|\$?(?:true|false|null))"""
_VALUE_STMT_RE = re.compile(r"^\s*" + _VALUE_ITEM + r"(?:\s*,\s*" + _VALUE_ITEM + r")*\s*,?\s*$", re.IGNORECASE)


def _is_value_stmt(stmt: str) -> bool:
    """A statement that is only literals/variables (`'a', 'docs'`, `$x.Name`, `1`), not a command."""
    return bool(_VALUE_STMT_RE.match(stmt))


def _value_only(inner: str) -> bool:
    """A subexpression whose statements are all values (`@('a', 'docs')`, `$(1+2)`, `$($x.Name)`) runs no command."""
    stmts = [s for s, _ in _split_statements(inner) if s.strip()]
    return all(_is_value_stmt(s) for s in stmts)


# `$(Split-Path -Path $venvDir -Leaf)`: only makes a text out of plain words and variables (Python's own Activate.ps1 has it)
_PATH_HELPER_RE = re.compile(
    r"""(?i)\s*(?:split-path|join-path|test-path|resolve-path|get-location|basename|dirname|pwd)"""
    r"""(?:\s+(?:\$\w[\w:.]*|'[^']*'|"[^"`$]*"|[\w./\\:-]+))*\s*""")


def _runs_command(inner: str, depth: int = 0) -> bool:
    """Whether some statement of `inner` starts with a command word (not a variable, literal or expression such as
    `$x -join ','`); a control statement (`if (...) { ... }`) counts when a block in it does. Used where the
    classifier stops following nesting (deep `$($x.Length)` expressions are not commands)."""
    for s, _ in _split_statements(inner):
        toks = _tokenize_statement(s)
        if not toks or _PATH_HELPER_RE.fullmatch(s):
            continue
        first = toks[0][1:] if toks[0].startswith("&") and len(toks[0]) > 1 else toks[0]
        if toks[0] == "&" and len(toks) > 1:
            first = toks[1].strip("'\"")
        m = re.match(r"[A-Za-z_][\w.\\/:-]*", first)
        if not m:
            continue
        if m.group(0).lower() in _CONTROL_VERBS:
            if depth < 3 and any(_runs_command(b, depth + 1) for b in re.findall(r"\{([^{}]*)\}", s)):
                return True
            continue
        return True
    return False


def _subexpressions(cmd: str, bash: bool) -> list[str]:
    return [t for _, t in _subexpressions_at(cmd, bash)]


def _subexpressions_at(cmd: str, bash: bool) -> list[tuple[int, str]]:
    """(offset, inner command text) of `$(...)` (both shells), `@(...)` (PowerShell, unquoted) and `` `...` `` (bash)
    outside single quotes, single-quoted here-strings and comments. Bash arithmetic `$((...))` is not a command.
    PowerShell escapes with a backtick (a backslash is a path character there); `@"..."@` here-strings expand
    `$(...)` unless it is backtick-escaped."""
    out: list[tuple[int, str]] = []
    i, n = 0, len(cmd)
    in_double = False
    while i < n:
        c = cmd[i]
        # Comments are text (`#` starting a word; PowerShell `<# ... #>` blocks).
        if not in_double and not bash and cmd.startswith("<#", i):
            end = cmd.find("#>", i + 2)
            i = n if end < 0 else end + 2
            continue
        if not in_double and c == "#" and (i == 0 or cmd[i - 1] in " \t\r\n;&|(" or (not bash and cmd[i - 1] in "{}")):
            end = cmd.find("\n", i)
            i = n if end < 0 else end
            continue
        if not in_double and not bash and cmd.startswith("@'", i):
            end = cmd.find("\n'@", i)
            i = n if end < 0 else end + 3
            continue
        if not in_double and not bash and cmd.startswith('@"', i):
            end = cmd.find('\n"@', i)
            body = cmd[i + 2 : (n if end < 0 else end)]
            k = 0
            while True:
                k = body.find("$(", k)
                if k < 0:
                    break
                if k > 0 and body[k - 1] == "`":  # `$( is literal text
                    k += 2
                    continue
                close = _match_paren(body, k + 1, False)
                if close < 0:
                    out.append((i + 2 + k, body[k + 2 :]))
                    break
                out.append((i + 2 + k, body[k + 2 : close]))
                k = close + 1
            i = n if end < 0 else end + 3
            continue
        if not in_double and c == "'":
            if bash and i > 0 and cmd[i - 1] == "$":  # ANSI-C $'...': backslash escapes
                end = i + 1
                while end < n and cmd[end] != "'":
                    end += 2 if cmd[end] == "\\" else 1
            elif bash:
                end = cmd.find("'", i + 1)
            else:  # PowerShell: '' inside single quotes is an escaped quote
                end = i + 1
                while end < n and not (cmd[end] == "'" and cmd[end + 1 : end + 2] != "'"):
                    end += 2 if cmd[end] == "'" else 1
            i = n if end < 0 or end >= n else end + 1
            continue
        if (bash and c == "\\") or (not bash and c == "`"):
            i += 2
            continue
        if c == '"':
            in_double = not in_double
            i += 1
            continue
        if c == "$" and cmd.startswith("$(", i) and not (bash and cmd.startswith("$((", i)):
            close = _match_paren(cmd, i + 1, bash)
            if close < 0:
                out.append((i, cmd[i + 2 :]))  # unbalanced: classify what follows rather than nothing
                break
            out.append((i, cmd[i + 2 : close]))
            i = close + 1
            continue
        if not bash and not in_double and cmd.startswith("@(", i):
            close = _match_paren(cmd, i + 1, bash)
            if close < 0:
                out.append((i, cmd[i + 2 :]))
                break
            out.append((i, cmd[i + 2 : close]))
            i = close + 1
            continue
        if bash and c == "`":
            end = i + 1
            while end < n and cmd[end] != "`":
                end += 2 if cmd[end] == "\\" else 1
            out.append((i, cmd[i + 1 : end]))
            if end >= n:
                break
            i = end + 1
            continue
        i += 1
    return [(p, x) for p, x in out if x.strip()]


def _parens_balanced(cmd: str) -> bool:
    """Balanced parentheses outside quotes (single quotes too, except in cmd where unmatched `)` is literal)."""
    is_cmd = _DIALECT.get() == "cmd"
    depth, q = 0, None
    for c in cmd:
        if q:
            if c == q:
                q = None
        elif c == '"' or (c == "'" and not is_cmd):
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                if is_cmd:
                    continue
                return False
            depth -= 1
    return depth == 0


_GLUED = re.compile(r"(?:[\"'\]@:]|\$\w+)$")  # what a PowerShell comment can follow without a space


def _drop_comments(cmd: str, dialect: str) -> tuple[str, bool]:
    """Strip comments outside quotes so apostrophes in comments (e.g. `# Don't`) do not break statement splitting.

    Returns (stripped text, certain). When hard constructs appear (`${...}`, escapes, backticks, heredocs, etc.),
    certain is False so the caller classifies both the stripped and original text.
    """
    if "#" not in cmd or dialect == "cmd":
        return cmd, True
    bash = dialect == "bash"
    esc = "\\" if bash else "`"
    starts = " \t\n;&|()<>" if bash else " \t\r\n;&|(){},"
    out: list[str] = []
    stack: list[str] = []  # what is open, innermost last: '"', "(", "$(" (also `@(`) or "${"
    word = False  # inside a word, where `#` is a plain character
    hard = "${" in cmd or "<<" in cmd or "((" in cmd or esc in cmd or '\\"' in cmd or "--%" in cmd or "<#" in cmd or (
        "`" in cmd or "$'" in cmd if bash else "@'" in cmd or '@"' in cmd)
    i, n = 0, len(cmd)
    while i < n:
        c = cmd[i]
        top = stack[-1] if stack else ""
        j = i + 1
        if c == esc:
            j = i + (3 if cmd.startswith("\r\n", i + 1) else 2)
            if top != '"' and cmd[i + 1 : i + 2] not in ("\n", "\r"):
                word = True  # a line continuation: bash joins the word, PowerShell reads a blank
            elif top != '"' and not bash:
                word = False
        elif top == '"':
            if c == '"' and not _escaped_quote(cmd, i, '"'):
                stack.pop()
                word = True
            elif cmd.startswith("$(", i) or cmd.startswith("${", i):
                stack.append(cmd[i : i + 2])
                word = False
                hard = True
                j = i + 2
            elif bash and c == "`":
                j = _backtick_end(cmd, i)
        elif top == "${":
            if c == "}":
                stack.pop()
                word = True
            elif c == '"':
                stack.append('"')
            elif cmd.startswith("$(", i):
                stack.append("$(")
                word = False
                j = i + 2
        elif not bash and cmd.startswith(("@'", '@"'), i) and (
                re.match(r"@['\"][ \t]*\r?\n", cmd[i : i + 80]) or i == 0 or cmd[i - 1] in " \t\r\n=(|;"):
            j = _here_string_end(cmd, i)
            word = True
        elif c == "'":
            if bash and i > 0 and cmd[i - 1] == "$":
                while j < n and cmd[j] != "'":
                    j += 2 if cmd[j] == "\\" else 1
            else:
                j = cmd.find("'", j)
                j = n if j < 0 else j
            if j >= n:
                out.append(cmd[i:])
                return "".join(out), False
            j += 1
            word = True
        elif c == '"':
            stack.append('"')
        elif cmd.startswith("${", i):
            stack.append("${")
            j = i + 2
        elif cmd.startswith("$(", i) or (not bash and cmd.startswith("@(", i)):
            stack.append("$(")
            word = False
            j = i + 2
        elif c == "(":
            stack.append("(")
            word = False
        elif c == ")":
            word = bash and top == "$("  # bash: `$(date)#x` is one word
            if top in ("(", "$("):
                stack.pop()
            else:
                hard = True
        elif bash and c == "`":
            j = _backtick_end(cmd, i)
            word = True
        elif c == "#" and (not word or (not bash and _GLUED.search(cmd, max(0, i - 80), i))):
            hard = hard or word  # PowerShell: `"x"# it's` and `$x# it's` can be comments too
            j = cmd.find("\n", i)
            i = n if j < 0 else j
            continue
        elif not bash and cmd.startswith("<#", i) and (not word or _GLUED.search(cmd, max(0, i - 80), i)):
            j = cmd.find("#>", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        elif not bash and re.match(r"--%(?:\s|$)", cmd[i : i + 4]):
            m = re.compile(r"[\n|]").search(cmd, i)  # PowerShell passes the rest on as it is, up to a pipe
            j = m.start() if m else n
            word = False
        else:
            word = c not in starts
        out.append(cmd[i:j])
        i = j
    text = "".join(out)
    # PowerShell reads curly quotes as quotes, bash a lone carriage return as a letter: only plain text is certain
    return text, not stack and not hard and not re.search(r"[^\t\n\x20-\x7e]", text.replace("\r\n", "\n"))


def _backtick_end(text: str, start: int) -> int:
    """Index just past a bash `` `...` `` that opens at ``start``."""
    j, n = start + 1, len(text)
    while j < n and text[j] != "`":
        j += 2 if text[j] == "\\" else 1
    return min(j + 1, n)


def _split_statements(cmd: str, seps: list[str] | None = None) -> list[tuple[str, bool]]:
    """Split a command line into (statement, receives_pipeline_input) pairs.

    Splits on `;`, newline, `&&`, `||`, `|`, and single `&` outside quotes, here-strings, script blocks, and (in cmd)
    parenthesized groups. When `seps` is given, records the preceding separator for each statement ("" for the first).
    """
    out: list[tuple[str, bool]] = []
    current: list[str] = []
    piped_cur = False
    in_quote: str | None = None
    ansi_q = False
    depth = 0
    is_cmd = _DIALECT.get() == "cmd"
    esc = {"bash": "\\", "ps": "`"}.get(_DIALECT.get())
    paren_ok = is_cmd and _parens_balanced(cmd)
    ps_paren = _DIALECT.get() == "ps" and _parens_balanced(cmd)  # `(A | B).Prop` is one statement
    pdepth = 0

    def in_cmd_for() -> bool:
        # cmd: `for ... do a & b` runs `a & b` once per item (the body takes the rest of the line)
        head = "".join(current[:400])
        return is_cmd and bool(re.match(r"(?is)\s*@?(?:for\s.+?\sdo|if)\s", head))
    prev_sep = [""]
    i, n = 0, len(cmd)

    def flush(next_piped: bool, sep: str = "") -> None:
        nonlocal current, piped_cur
        s = "".join(current).strip()
        if s:
            out.append((s, piped_cur))
            if seps is not None:
                seps.append(prev_sep[0])
        if sep or s:
            prev_sep[0] = sep
        current = []
        piped_cur = next_piped

    while i < n:
        c = cmd[i]
        if in_quote:
            current.append(c)
            if ansi_q and c == "\\" and i + 1 < n:  # inside $'..' a backslash escapes `'`
                current.append(cmd[i + 1])
                i += 2
                continue
            if c == in_quote and not _escaped_quote(cmd, i, in_quote):
                in_quote = None
            i += 1
            continue
        if cmd.startswith(("@'", '@"'), i) and (i == 0 or cmd[i - 1] in " \t\r\n=(|;"):
            end = _here_string_end(cmd, i)
            current.append(cmd[i:end])
            i = end
            continue
        if c == "`" and cmd.startswith(("\n", "\r\n"), i + 1):  # PowerShell line continuation: one statement
            current.append(" ")
            i += 3 if cmd.startswith("\r\n", i + 1) else 2
            continue
        if c == esc and cmd[i + 1 : i + 2] in ('"', "'", esc) and i + 1 < n:
            current.append(cmd[i : i + 2])  # `'don'\\''t'`, `it\\'s`: an escaped quote opens nothing
            i += 2
            continue
        if c in ('"', "'"):
            in_quote = c
            ansi_q = c == "'" and i > 0 and cmd[i - 1] == "$" and _DIALECT.get() == "bash"
            current.append(c)
        elif c == "{":
            depth += 1
            current.append(c)
        elif c == "}":
            depth = max(0, depth - 1)
            current.append(c)
        elif paren_ok and c == "(" and (pdepth > 0 or re.search(
                r"(?is)(?:^|[&|(]|\bdo|\belse)\s*$|^\s*@?if\s", "".join(current[-200:]))):
            pdepth += 1
            current.append(c)
        elif paren_ok and c == ")" and pdepth > 0:
            pdepth -= 1
            current.append(c)
        elif ps_paren and c == "(" and depth == 0:
            pdepth += 1
            current.append(c)
        elif ps_paren and c == ")" and depth == 0 and pdepth > 0:
            pdepth -= 1
            current.append(c)
        elif depth > 0 or pdepth > 0 or (c in "&|" and in_cmd_for()):
            current.append(c)
        elif cmd.startswith(("&&", "||"), i):
            flush(False, cmd[i : i + 2])
            i += 2
            continue
        elif c == "|" and _DIALECT.get() == "bash" and _ends_force_redirect(current):
            current.append(c)  # `>|` (bash/zsh force-overwrite) is a redirect, not a pipe (unlike PowerShell/cmd)
        elif c == "|":
            flush(True, "|")
        elif c in (";", "\n", "\r"):
            flush(False, ";")
        elif c == "&":
            before = "".join(current).rstrip()
            if before and not before.endswith((">", "^")):
                flush(False, "&")
            else:
                current.append(c)
        else:
            current.append(c)
        i += 1
    flush(False)
    return out


# Verb tables

_LISTER_VERBS = frozenset({"get-childitem", "gci", "ls", "dir", "get-item", "gi"})
_BLOCK_VERBS = frozenset({"foreach-object", "%"})
_CONTROL_VERBS = frozenset({"if", "elseif", "else", "foreach", "for", "while", "do", "try", "catch", "finally", "switch"})
_SINGLE_WRITERS: dict[str, tuple[str, ...]] = {
    # verb -> positional parameter order (the path parameter is first)
    "set-content": ("path", "value"), "sc": ("path", "value"),
    "add-content": ("path", "value"), "ac": ("path", "value"),
    "out-file": ("filepath", "encoding"),
    "export-csv": ("path", "delimiter"), "epcsv": ("path", "delimiter"),
    "tee-object": ("filepath",), "tee": ("filepath",),
    "new-item": ("path",), "ni": ("path",),
}
_MULTI_CREATORS = frozenset({"mkdir", "md", "touch"})
_COPIERS = frozenset({"copy-item", "cpi", "cp", "copy", "xcopy"})
_MOVERS = frozenset({"move-item", "mi", "mv", "move"})
_RENAMERS = frozenset({"rename-item", "ren", "rni", "rename"})
_SLASH_FLAG_VERBS = frozenset({"xcopy", "robocopy", "copy", "move", "ren", "rename", "del", "erase", "rd", "rmdir"})
_VALUE_PARAMS = (
    "path", "literalpath", "filepath", "destination", "value", "encoding", "itemtype", "name", "newname",
    "inputobject", "width", "delimiter", "stream", "filter", "include", "exclude", "credential", "outfile",
)
_PARAM_ALIASES = {"lp": "literalpath", "pspath": "literalpath", "fullname": "literalpath"}
# Common parameters that take a value but never name a target; consumed so their value is not a positional.
_CONSUME_PARAMS = frozenset({
    "erroraction", "ea", "warningaction", "wa", "informationaction", "infa", "errorvariable", "ev",
    "warningvariable", "wv", "informationvariable", "iv", "outvariable", "ov", "outbuffer", "ob",
    "pipelinevariable", "pv", "depth", "attributes", "totalcount", "readcount", "tail", "first", "last",
    "skip", "property", "expandproperty", "pattern", "context", "codepage",
})
_PATH_PARAMS = ("path", "literalpath", "filepath")
_READ_VERBS_EXTRA = frozenset({
    "rg", "wc", "head", "tail", "less", "more", "diff", "fc", "comp", "cmp", "tree", "where", "which",
    "test-path", "get-item", "gi", "get-itemproperty", "resolve-path", "rvpa", "split-path", "join-path",
    "measure-object", "measure", "get-filehash", "select-object", "format-list", "format-table",
    "compare-object", "write-error", "write-verbose",
})
_FIND_WRITE_FLAGS = frozenset({"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"})
_PY_INTERPS = frozenset({"python", "python3", "py", "pythonw"})
_RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "conda": "run"}
_RUNNER_VALUE_OPTS = frozenset({
    "--python", "-p", "--with", "--project", "--directory", "-C", "--env-file", "--package", "--group", "--extra",
    "--index", "-n", "--name", "--prefix",
})
_PY_READONLY_MODULES = frozenset({"json.tool", "mypy", "flake8", "pylint", "pyflakes", "pydoc", "http.server", "site", "platform"})
_PIP_READONLY = frozenset({"list", "show", "freeze", "check", "--version", "-V"})
_NODE_VALUE_OPTS = frozenset({"-r", "--require", "--import", "--loader", "-C", "--conditions", "--env-file"})
_GIT_NO_SCAN_SUBS = frozenset({
    "status", "diff", "log", "show", "blame", "grep", "ls-files", "ls-tree", "rev-parse", "describe",
    "shortlog", "cat-file", "whatchanged", "check-ignore", "check-attr", "ls-remote", "reflog",
    "count-objects", "var", "help", "add", "commit", "branch", "tag", "remote", "config", "push", "fetch",
})
_GIT_OUTPUT_SUBS = frozenset({"diff", "log", "show", "format-patch"})
# `git stash <this>` puts no files away; every other form (push, save, options, none) does.
_GIT_STASH_KEEPS_FILES = frozenset({
    "list", "show", "pop", "apply", "drop", "clear", "branch", "create", "store", "export", "import", "-h", "--help",
})
_NULL_TARGETS = frozenset({"$null", "nul", "/dev/null", "nul:"})
_CLASS_SET = (DOCS_DIR, HOOK_CONFIG, GOVERNANCE_FILES, IDE_USER_CONFIG, UNRESOLVABLE, AGENT_INSTRUCTIONS)


def _unquote(tok: str) -> str:
    t = tok.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'"):
        t = t[1:-1]
    return t.strip("\"', ")


def _prep_path(tok: str, cwd: str | None, config: PathConfig, bash: bool) -> str:
    """Strip quotes, expand $PWD / $HOME prefixes, map Git Bash /c/... paths inside bash -c."""
    if bash and "$'" in tok:  # $'\x2eagents/a.md' is decoded as bash does
        decoded = _bash_word_value(tok.strip())
        if decoded is not None:
            tok = decoded
    if bash and re.search(r"""\S["']|["']\S""", tok.strip()):  # bash strips inner quotes: "$D"/a.md, ."".claude
        tok = re.sub(r'"([^"]*)"|\'([^\']*)\'', lambda m: m.group(1) if m.group(1) is not None else m.group(2), tok)
    p = _unquote(tok)
    low = p.lower()
    for var in ("${pwd}", "$pwd"):
        if low.startswith(var) and (len(p) == len(var) or p[len(var)] in "/\\"):
            from rge.agy.paths import _base_dir

            # $PWD is the resolved cwd (relative cwd is joined to workspace root and clamped)
            base = _base_dir(cwd, config.workspace_roots[0] if config.workspace_roots else "")
            if base is None:
                return p  # unknown base: leave $PWD unexpanded, so the path stays a variable (not resolved)
            return base + p[len(var):]
    for var in ("${env:userprofile}", "$env:userprofile", "${home}", "$home"):
        if low.startswith(var) and (len(p) == len(var) or p[len(var)] in "/\\"):
            return "~" + p[len(var):]
    if bash and re.match(r"^/[A-Za-z](?:/|$)", p):
        return p[1] + ":/" + p[3:]
    return p


def _is_upstream_ref(tok: str) -> bool:
    """True for `$_` / `$PSItem` (including double-quoted); single-quoted `'$_x'` is literal."""
    if tok.strip().lstrip("(@").startswith("'"):
        return False
    low = _unquote(tok).lower().rstrip(")")
    return low.startswith(("$_", "$psitem"))


_PS_DELETE_VALUE_PARAMS = ("path", "literalpath", "filter", "include", "exclude", "credential", "stream")


def _recursive_delete(verb: str, args: list[str], dialect: str, raw_verb: str = "") -> bool:
    """True when the delete removes a whole tree (bash `rm -r`, PowerShell `-Recurse`, cmd `/s`)."""
    if verb == "rm" and (dialect == "cmd" or _exe_basename(raw_verb) != raw_verb.strip("\"'").lower()):
        dialect = "bash"  # `rm.exe --recursive x`, `cmd /c rm -rf x`
    if dialect == "cmd":
        if verb not in ("rd", "rmdir", "del", "erase"):
            return False
        for t in args:
            m = re.match(r"((?:/[A-Za-z?](?::[^\s\"/]*)?)+)(?=\"|$)", t)  # `/s"build"`
            if m and re.search(r"/s(?![A-Za-z])", m.group(1), re.I):
                return True
        return False
    if dialect == "bash":
        if verb != "rm":
            return False
        for raw in args:
            t = _unquote(raw)  # bash strips quotes before rm sees flags
            if t == "--":
                break
            if t == "--recursive" or (re.fullmatch(r"-[A-Za-z]+", t) and ("r" in t or "R" in t)):
                return True
        return False
    recurse, skip = False, False
    for raw in args:
        if skip:
            skip = False
            continue
        t = raw.strip()
        if t == "--":
            break
        m = re.fullmatch(r"-([A-Za-z]+)(?::(.*))?", t)
        if not m:
            continue
        name, val = m.group(1).lower(), m.group(2)
        false = val is not None and val.strip().lower() in ("$false", "0", "$null")
        true = val is None or val.strip().lower() in ("$true", "1")
        if any(p.startswith(name) for p in _PS_DELETE_VALUE_PARAMS) and len(name) >= 2 or name in ("p", "lp"):
            skip = val is None  # `-Path -r` is a path named -r
        elif "recurse".startswith(name):
            recurse = recurse or not false
        elif (name == "wi" or len(name) >= 2 and "whatif".startswith(name)) and true:
            return False  # dry run deletes nothing when -WhatIf is surely on (bare, :$true, :1)
        elif name in ("rf", "fr"):
            recurse = True  # the bash habit; PowerShell itself rejects it, so asking costs nothing
    return recurse


def _is_slash_flag(tok: str) -> bool:
    return bool(re.fullmatch(r"/[A-Za-z]+(?::\S*)?", tok))


def _canon_param(flag: str) -> str | None:
    name = flag.lstrip("-").split(":", 1)[0].lower()
    if not name:
        return None
    if name in _PARAM_ALIASES:
        return _PARAM_ALIASES[name]
    if name in _VALUE_PARAMS:
        return name
    cands = {c for c in _VALUE_PARAMS if c.startswith(name)} | {v for k, v in _PARAM_ALIASES.items() if k.startswith(name)}
    return next(iter(cands)) if len(cands) == 1 else None


def _parse_operands(tokens: list[str], slash_flags: bool = False) -> tuple[dict[str, str], list[str]]:
    """PowerShell-style operand parsing: named value parameters (prefix match) and positionals."""
    named: dict[str, str] = {}
    positionals: list[str] = []
    k = 1
    while k < len(tokens):
        tok = tokens[k]
        if tok.startswith("-") and len(tok) > 1 and not tok[1].isdigit():
            canon = _canon_param(tok)
            if canon is None and tok.lstrip("-").split(":", 1)[0].lower() in _CONSUME_PARAMS:
                canon = "_consumed"
            if canon is not None:
                if ":" in tok:
                    named[canon] = tok.split(":", 1)[1]
                elif k + 1 < len(tokens):
                    named[canon] = tokens[k + 1]
                    k += 1
            k += 1
            continue
        if slash_flags and _is_slash_flag(tok):
            k += 1
            continue
        positionals.append(tok)
        k += 1
    return named, positionals


# Programs that run the command after them (rewritten before classification; env/sudo keep assignments and chdir).
# `command -v`/`sudo -l` do not run; `env -S`/`sudo -R` are uninspected; `time -o`/`sudo -e` write; xargs adds args.
_PRE_BASH = frozenset({"command", "builtin", "exec", "nohup", "setsid", "env", "nice", "timeout", "time", "stdbuf",
                       "xargs", "noglob", "nocorrect", "repeat"})
_PRE_ANY = frozenset({"sudo", "doas"})
# program -> (short options that take a value, long options that take a value)
_PRE_OPTS: dict[str, tuple[str, frozenset[str]]] = {
    "command": ("", frozenset()),
    "builtin": ("", frozenset()), "nohup": ("", frozenset()), "noglob": ("", frozenset()),
    "nocorrect": ("", frozenset()),
    "setsid": ("", frozenset()),
    "exec": ("a", frozenset()),
    "env": ("uCSa", frozenset({"--unset", "--chdir", "--split-string", "--argv0"})),
    "nice": ("n", frozenset({"--adjustment"})),
    "timeout": ("sk", frozenset({"--signal", "--kill-after"})),
    "time": ("of", frozenset({"--output", "--format"})),
    "stdbuf": ("ioe", frozenset({"--input", "--output", "--error"})),
    "xargs": ("ILnPsEda", frozenset({"--max-procs", "--max-args", "--max-lines", "--max-chars", "--eof",
                                     "--delimiter", "--arg-file", "--process-slot-var"})),
    "sudo": ("CDghprRtTUu", frozenset({"--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot",
                                       "--role", "--type", "--command-timeout", "--other-user", "--user"})),
    "doas": ("uC", frozenset()),
}
_SUDO_NO_RUN = frozenset({"-l", "--list", "-v", "--validate", "-V", "--version", "--help", "-K",
                          "--remove-timestamp"})
_REDIR_WORD = re.compile(r"^(?:\d+|&)?(?:>>?[|!]?|>&|<)")
_REDIR_ONLY = re.compile(r"^(?:\d+|&)?(?:>>?[|!]?|>&|<)$")


class _Pre:
    def __init__(self) -> None:
        self.text = ""
        self.lookup = False  # nothing runs (`command -v x`, `sudo -l`)
        self.opaque = ""  # a reason the command cannot be read (`env -S 'cmd'`)
        self.chdir: str | None = None
        self.xargs = False
        self.writes: list[tuple[str, str | None]] = []  # (target, folder in effect)


def _shell_words(text: str) -> list[tuple[str, int, int]]:
    """Words of a statement with their spans (quotes and backslash escapes kept inside a word)."""
    out: list[tuple[str, int, int]] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        s, quote = i, None
        while i < n and (quote or not text[i].isspace()):
            c = text[i]
            if quote:
                if c == quote and not _escaped_quote(text, i, quote):  # by dialect
                    quote = None
            elif c in "'\"":
                quote = c
            elif c == "\\" and _DIALECT.get() == "bash":  # a path character in PowerShell and cmd
                i += 1
            i += 1
        out.append((text[s:i], s, i))
    return out


def _parse_pre_opts(words: list[str], i: int, short_val: str, long_val: frozenset[str]) -> tuple[int, list[tuple[str, str | None]]]:
    opts: list[tuple[str, str | None]] = []
    while i < len(words):
        w = words[i]
        if w == "--":
            i += 1
            break
        if not w.startswith("-") or w == "-":
            break
        if w.startswith("--"):
            name, eq, val = w.partition("=")
            if eq:
                opts.append((name, val))
                i += 1
            elif name in long_val:
                opts.append((name, words[i + 1] if i + 1 < len(words) else ""))
                i += 2
            else:
                opts.append((name, None))
                i += 1
            continue
        if re.fullmatch(r"-\d+", w):  # nice -10
            opts.append((w, None))
            i += 1
            continue
        j, used_next = 1, False
        while j < len(w):
            c = w[j]
            if c in short_val:
                if j + 1 < len(w):
                    opts.append(("-" + c, w[j + 1:]))
                else:
                    opts.append(("-" + c, words[i + 1] if i + 1 < len(words) else ""))
                    used_next = True
                break
            opts.append(("-" + c, None))
            j += 1
        i += 2 if used_next else 1
    return i, opts


def _precommand_rewrite(stmt: str, dialect: str) -> _Pre | None:
    spans = _shell_words(stmt)
    raw = [w for w, _, _ in spans]
    words = [_unquote(w) for w in raw]
    n = len(words)
    info = _Pre()
    keep: list[str] = []  # redirections and NAME=VAL prefixes, kept as text
    k = 0
    changed = False

    def skip_redirs(i: int) -> int:
        while i < n and _REDIR_WORD.match(words[i]) and not raw[i].startswith(("'", '"')):
            keep.append(raw[i])
            if _REDIR_ONLY.match(words[i]) and i + 1 < n:
                keep.append(raw[i + 1])
                i += 1
            i += 1
        return i

    while True:
        k = skip_redirs(k)
        while k < n and changed and re.match(r"^[A-Za-z_]\w*=", words[k]):  # env/sudo NAME=VAL
            keep.append(raw[k])
            k += 1
            k = skip_redirs(k)
            if k < n and words[k] == "--":
                k += 1
        if k >= n:
            break
        name = _exe_basename(words[k])
        if name in _RUNNERS:
            r_rest = _strip_runner(words[k:])
            if r_rest and len(r_rest) < n - k and (
                    _exe_basename(r_rest[0]) in _PRE_ANY or (dialect == "bash" and _exe_basename(r_rest[0]) in _PRE_BASH)):
                r_dir = _runner_directory(words[k: n - len(r_rest)])
                if r_dir:
                    info.chdir = r_dir
                k = n - len(r_rest)
                changed = True
                continue
        if name not in _PRE_ANY and not (dialect == "bash" and name in _PRE_BASH):
            break
        changed = True
        if name == "repeat":
            k += 2
            continue
        short_val, long_val = _PRE_OPTS[name]
        nk, opts = _parse_pre_opts(words, k + 1, short_val, long_val)
        names = {o for o, _ in opts}
        if name == "env" and nk < n and words[nk] == "-":
            nk += 1  # `env -` is `env -i`
        if name == "command" and names & {"-v", "-V"}:
            info.lookup = True
        if name == "env" and names & {"-S", "--split-string"}:
            info.opaque = "env -S runs a command line given as one string"
        if name == "sudo" and names & {"-R", "--chroot"}:
            info.opaque = "sudo -R runs the command under another root folder"
        if name == "sudo" and names & _SUDO_NO_RUN:
            info.lookup = True
        if name == "doas" and "-C" in names:
            info.lookup = True  # doas -C only checks a configuration
        for o, v in opts:
            if v is None:
                continue
            if (name, o) in (("env", "-C"), ("env", "--chdir"), ("sudo", "-D"), ("sudo", "--chdir")):
                absolute = bool(re.match(r"^(?:[A-Za-z]:[\\/]|[\\/]|~)", v))
                info.chdir = v if info.chdir is None or absolute else info.chdir.rstrip("/\\") + "/" + v
            elif (name, o) in (("time", "-o"), ("time", "--output")):
                info.writes.append((v, info.chdir))
        if name == "sudo" and names & {"-e", "--edit"}:
            info.writes.extend((w, info.chdir) for w in words[nk:] if not w.startswith("-"))
            info.lookup = True
        if name == "timeout":
            nk += 1  # the duration
        if name == "xargs":
            info.xargs = True
        k = nk
        if info.lookup or info.opaque:
            break
    if not changed:
        return None
    rest = stmt[spans[k][1]:] if k < n and not (info.lookup or info.opaque) else ""
    if info.xargs and not rest.strip() and not (info.lookup or info.opaque):
        rest = "echo"  # xargs with no command runs echo
    info.text = " ".join([*[x for x in keep if re.match(r"^[A-Za-z_]\w*=", _unquote(x))], rest,
                          *[x for x in keep if not re.match(r"^[A-Za-z_]\w*=", _unquote(x))]]).strip()
    return info


# Commands that only read whatever arguments they get (xargs may hand them any argument)
_ONLY_READS = frozenset({"cat", "type", "grep", "rg", "egrep", "fgrep", "wc", "head", "tail", "ls", "stat", "du",
                         "md5sum", "sha1sum", "sha256sum", "echo", "printf", "basename", "dirname", "realpath",
                         "readlink", "test", "[", "true", "false", "diff", "cmp"})
# Pipeline stages that pass on (part of) their input unchanged; any other middle stage makes the text unknown
_PIPE_KEEPS = frozenset({"cat", "type", "gc", "get-content", "tee", "tee-object", "grep", "egrep", "fgrep", "rg",
                         "findstr", "select-string", "head", "tail", "sort", "sort-object", "uniq", "more", "less",
                         "out-string", "echo", "write-output", "printf", "print"})

_ZSH_SHORT_FOR = re.compile(r"(?s)^for\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(\S.*)$")
_ZSH_SHORT_COND = re.compile(r"(?s)^(\[\[\s.*?\s\]\]|\[\s.*?\s\]|\(\(.*?\)\))\s+(?!then\b)([^\s<>;&|].*)$")


def _spaced_bang_redirect(text: str) -> bool:
    """True for an unquoted, unescaped `>!`, `>>!`, or `>&!` followed by whitespace or end of text."""
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if quote:
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"':
                i += 1
        elif c == "\\":
            i += 1
        elif c in "'\"":
            quote = c
        elif c == ">":
            j = i + 1
            if j < n and text[j] == ">":
                j += 1
            if j < n and text[j] == "&":
                j += 1
            if j < n and text[j] == "!" and (j + 1 == n or text[j + 1].isspace()):
                return True
        i += 1
    return False


def _ends_force_redirect(current: list[str]) -> bool:
    """True when `current` ends in unescaped `>` or `>&` so a following `|` is part of `>|` / `>&|`."""
    s = "".join(current)
    if s.endswith(">&"):
        s = s[:-1]
    if not s.endswith(">"):
        return False
    backslashes = len(s) - 1 - len(s[:-1].rstrip("\\"))
    return backslashes % 2 == 0  # `\\>|` is a literal backslash and a real `>|`


def _extract_redirects(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Find redirect targets anywhere outside quotes (``>``, ``>>``, ``N>``, ``*>``, attached or spaced)."""
    targets: list[str] = []
    rest: list[str] = []
    bash_text = _DIALECT.get() == "bash"
    k = 0
    while k < len(tokens):
        tok = tokens[k]
        if tok.startswith(("@'", '@"', '"', "'")):
            rest.append(tok)
            k += 1
            continue
        in_q: str | None = None
        gt = -1
        for idx, ch in enumerate(tok):
            if in_q:
                if ch == in_q:
                    in_q = None
            elif ch in ('"', "'"):
                in_q = ch
            elif ch == ">" and not (not bash_text and idx > 0 and tok[idx - 1] == "\\" and len(tok) <= idx + 1) \
                    and not (bash_text and (idx - len(tok[:idx].rstrip("\\"))) % 2 == 1):
                # In bash/zsh text, an odd backslash count escapes `>` anywhere in the word; in PowerShell/cmd `\` is
                # a path char so only a trailing `\>` escapes.
                gt = idx
                break
        if gt == -1:
            rest.append(tok)
            k += 1
            continue
        prefix = tok[:gt]
        if prefix in ("1", "2", "3", "4", "5", "6", "*"):
            prefix = ""
        after = tok[gt + 1 :]
        if after.startswith(">"):
            after = after[1:]
        bang = False
        if after[:2] in ("&|", "&!") and _DIALECT.get() == "bash":
            after = after[1:]  # zsh `>&|` / `>&!` (stdout and stderr, overwrite)
        if after.startswith("|"):
            after = after[1:]  # `>|`, `>>|` overwrite target
        elif after.startswith("!") and _DIALECT.get() == "bash":
            # zsh `>!` overwrites target while bash/sh/dash write `!` or `!name`; keep both readings.
            # Guarded to bash-dialect text because cmd uses `>!a!` for delayed expansion.
            bang = True
            after = after[1:]
        if prefix:
            rest.append(prefix)
        if after.startswith("&"):
            rest_amp = after[1:]
            if rest_amp.isdigit() or rest_amp == "-":
                k += 1
                continue  # stream duplication such as 2>&1
            if rest_amp:
                after = rest_amp
            elif k + 1 < len(tokens) and not tokens[k + 1].isdigit():
                after = ""
            else:
                k += 1
                continue
        if after:
            target = after
        elif k + 1 < len(tokens):
            target = tokens[k + 1]
            if bang:
                # Keep the next word as both redirect target (zsh) and command argument (bash).
                rest.append(target)
            k += 1
        else:
            target = ""
        if bang:
            targets.append("!" + after)
        if target and _unquote(target).lower() not in _NULL_TARGETS:
            targets.append(target)
        k += 1
    return targets, rest


def _mention_candidates(tokens: list[str], stmt: str) -> list[str]:
    """Unknown-tier candidates: positionals, option values (``--opt=v``, ``-Opt:v``, ``-oPATH``), ``key=path``
    tokens, and path-like substrings inside quoted text."""
    cands: list[str] = []
    for tok in tokens[1:]:
        raw = tok.strip()
        if raw.startswith("-"):
            m = re.match(r"^--?[A-Za-z][\w-]*[=:](.+)$", raw)
            if m:
                cands.append(m.group(1))
            elif re.match(r"^-[A-Za-z][^-=\s]", raw) and re.search(r"[\\/]", raw[2:]):
                cands.append(raw[2:])
            continue
        if _is_flag(raw):
            continue
        m = re.match(r"^[A-Za-z_]\w*=(.+)$", raw)
        if m and re.search(r"[\\/]", m.group(1)):
            cands.append(m.group(1))
            continue
        cands.append(raw)
    for q in re.finditer(r'"([^"]*)"|\'([^\']*)\'', stmt):
        for m in PATH_SUBSTR_RE.finditer(q.group(1) or q.group(2) or ""):
            cands.append(m.group(0).rstrip(")]}',; ").lstrip("([{'\""))
    return cands


# Read-only programs -> options with no value (unlisted options keep next word, e.g. `--output docs/r.txt`).
_READ_TOOLS: dict[str, frozenset[str]] = {
    "prettier": frozenset({"--check", "-c", "--list-different", "-l"}),
    "markdownlint": frozenset({"--json", "-j", "--dot", "-d", "--quiet", "-q", "-i"}),
    "markdownlint-cli": frozenset({"-i"}), "markdownlint-cli2": frozenset(), "markdown-link-check": frozenset({"-q", "-v", "-p"}),
    "cspell": frozenset({"--no-progress", "--quiet", "--no-summary"}), "yamllint": frozenset({"-s", "--strict"}),
    "ruff": frozenset({"--check", "--diff", "-q", "--quiet", "--no-cache"}), "flake8": frozenset({"--count", "--statistics"}),
    "vale": frozenset(), "codespell": frozenset(), "doctest": frozenset({"-v"}), "pandoc": frozenset({"-s", "--standalone"}),
    "pytest": frozenset({"-q", "-v", "-vv", "-x", "-s", "-ra", "--lf", "--ff", "--doctest-modules"}),
    "code": frozenset({"-r", "-n", "-g", "--goto"}), "notepad": frozenset(), "notepad++": frozenset(),
    "import-csv": frozenset(), "ipcsv": frozenset(),
}
_WRITING_OPTION = re.compile(r"--?(?:fix|write|add-|unsafe|in-?place|install|uninstall|update|init|inter)|-[a-zA-Z]*[wfi][a-zA-Z]*(?:=.*)?$", re.I)
_LEAVES_OUT = re.compile(r"--(?:ignore|ignore-glob|exclude|extend-exclude|skip|deselect)(=.*)?", re.I | re.S)  # names what is not read


_FIND_PLAIN = frozenset({"-print", "-print0", "-depth", "-xdev", "-mount", "-noleaf", "-true"})  # tests that leave nothing out


def _find_deletes(tokens: list[str], cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    """`find . -delete`, `find . -name '*.json' -exec rm {} +`: the protected files that go. Only plain commands are judged (names,
    `-type`, depth); with `-o`, `-path`, `-prune`, `-mtime` and the like RGE does not work out what is left, and does not guess."""
    words = [_unquote(t) for t in tokens[1:]]
    low = [w.lower() for w in words]
    k = 0
    while k < len(words) and (words[k] in ("-H", "-L", "-P") or words[k][:1] not in ("-", "(", "\\", "!")):
        k += 1
    roots = list(dict.fromkeys(w for w in words[:k] if w[:1] != "-")) or ["."]
    names: list[str] = []
    left_out: list[str] = []
    kind, depth, folders, negated = "", 99, False, False
    while k < len(words):
        w, value = low[k], words[k + 1] if k + 1 < len(words) else ""
        if w == "-delete":
            break
        if w in ("-exec", "-execdir", "-ok", "-okdir"):
            if _exe_basename(value) not in ("rm", "unlink", "del"):
                return []
            folders = any(re.fullmatch(r"-[a-z]*r[a-z]*|--recursive", x) for x in low[k + 2:])
            break
        if w in ("!", "\\!", "-not"):
            negated = True
            k += 1
            continue
        if w in ("-name", "-iname"):
            (left_out if negated else names).append(value)
            k += 1
        elif w in ("-type", "-maxdepth", "-mindepth") and not negated:
            if w == "-type":
                kind = value
            elif w == "-maxdepth":
                depth = int(value) if re.fullmatch(r"[0-9]{1,4}", value) else 99
            k += 1
        elif w not in _FIND_PLAIN or negated:
            return []
        negated = False
        k += 1
    else:
        return []  # nothing is deleted
    if len(names) > 1 or kind not in ("", "f", "d"):
        return []

    out: list[Query] = []
    for root in roots[:_MAX_LOOP_ITEMS]:
        inside = classify_path(_prep_path(root, cwd, config, bash), cwd, config) in _CLASS_SET
        if kind != "d" and (depth > 1 or inside):  # protected files are not directly in the project folder
            out.extend(_glob_queries(root.rstrip("/\\") + "/*", cwd, config, bash, False, True, tuple(left_out), tuple(names)))
        if folders and kind != "f" and depth > 0:
            full = normalize_path(_prep_path(root, cwd, config, bash), cwd, config.workspace_roots[0] if config.workspace_roots else "").rstrip("/")
            for zone in dict.fromkeys(z.rstrip("/") for z in _zone_dirs(config)):
                for d in (zone, zone + "/hooks"):
                    base = d.rsplit("/", 1)[-1]
                    if full and d.startswith(full + "/") and d[len(full) + 1:].count("/") < depth and os.path.isdir(d) and (
                            not names or fnmatch.fnmatchcase(base, names[0].lower())) and not any(fnmatch.fnmatchcase(base, x.lower()) for x in left_out):
                        out.extend(q for q in _delete(d, cwd, config, False) if q.resource in _CLASS_NAMES)
    return out


def _written_words(tokens: list[str]) -> list[str]:
    """The words of an unknown program that can name a file it writes: not the files a known reader is given, and not
    the text of a title, body or message."""
    toks = tokens
    if any(re.search(r"[({]", re.sub(r"'[^']*'|\"[^\"]*\"", "", t)) for t in toks[1:]):
        return tokens  # `pytest (Remove-Item x)`: PowerShell runs what is in the parentheses
    if toks and _exe_basename(toks[0]) in ("npx", "pnpx", "bunx"):
        k = 1
        while k < len(toks) and toks[k] in ("-y", "--yes", "--no-install", "--no"):
            k += 1
        toks = toks[k:]
    if not toks:
        return tokens
    name = _exe_basename(toks[0])
    name = name.split("@", 1)[0] or name
    if name in ("gh", "npm"):
        text = {"--message", "-m"} if name == "npm" and toks[1:2] == ["version"] else (
            {"--title", "-t", "--body", "-b", "--notes", "-n", "--search", "-S", "--comment"}
            if name == "gh" and toks[1:2] and toks[1] in ("pr", "issue", "release") and toks[2:3] not in (["download"], ["checkout"])
            else set())
        kept, skip = [], False
        for t in toks:
            if skip or t.split("=", 1)[0] in text:
                skip = not skip and "=" not in t
                continue
            kept.append(t)
        return kept
    flags = _READ_TOOLS.get(name)
    words = toks[1:]
    if flags is None or any(_WRITING_OPTION.match(t) for t in words if t.startswith("-") and t not in flags):
        return tokens
    first = next((t for t in words if not t.startswith("-")), "")
    if name == "ruff" and first != "check" and not (first == "format" and {"--check", "--diff"} & set(words)) or \
            name == "prettier" and not flags & set(words) or name in ("cspell", "vale") and first in ("init", "link", "add", "sync"):
        return tokens
    out = [bool(_LEAVES_OUT.fullmatch(t)) for t in words]
    return [toks[0]] + [t for k, t in enumerate(words) if not out[k] and (t.startswith("-") or (
        k and words[k - 1].startswith("-") and "=" not in words[k - 1] and words[k - 1] not in flags and not out[k - 1]))]


def _scan_words(tokens: list[str], stmt: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    """`_scan_mentions` for a program RGE does not classify otherwise."""
    kept = _written_words(tokens)
    return _scan_mentions(kept, stmt if kept is tokens else " ".join(kept), cwd, config, bash)


def _scan_mentions(tokens: list[str], stmt: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    """Unknown tier: a docs or protected path mentioned anywhere counts as a write (one per class)."""
    queries: list[Query] = []
    seen: set[tuple[ResourceClass, bool]] = set()
    for cand in _mention_candidates(tokens, stmt):
        p = _prep_path(cand, cwd, config, bash)
        if not p:
            continue
        rc = classify_path(p, cwd, config)
        key = (rc, p.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower() in config.instruction_names)
        if rc in _CLASS_SET and key not in seen:  # docs/CLAUDE.md after docs/a.md still counts
            seen.add(key)
            queries.extend(_expand_path_queries("write_file", p, cwd, config))
    return queries


def _write(target: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    p = _prep_path(target, cwd, config, bash)
    _note_written(p, cwd, config)
    return _expand_path_queries("write_file", p, cwd, config) if p else []


def _delete(target: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    p = _prep_path(target, cwd, config, bash)  # not noted as written: a delete creates no script
    full = normalize_path(p, cwd, config.workspace_roots[0] if config.workspace_roots else "").rstrip("/") if p else ""
    if full and any(h.startswith(full + "/") for h in config.hook_dirs if h.endswith("/hooks.json")):
        return [Query("delete_file", "Protected", "a folder with Antigravity's hooks.json")]
    return _expand_path_queries("delete_file", p, cwd, config) if p else []


def _is_whole_drive(target: str, cwd: str | None, config: PathConfig, bash: bool) -> bool:
    """`D:\\`, `D:\\*`, `/d/`, `/`: blocked, because a host in full access may not show a question."""
    p = _unquote(target).strip().replace("\\", "/")
    p = re.sub(r"/(?:\*/?|\*\.\*|\.)?$", "/", p)
    if re.fullmatch(r"(?:[A-Za-z]:)?/*", p) and p:
        return True
    full = normalize_path(_prep_path(p, cwd, config, bash), cwd, config.workspace_roots[0] if config.workspace_roots else "") if p else ""
    return bool(re.fullmatch(r"(?:[A-Za-z]:)?/*", full)) and bool(full)


_WILDCARD = re.compile(r"[*?\[]")
_MAX_GLOB_HITS = 256  # matched entries looked at, protected-looking names first
_MAX_GLOB_NAMES = 100_000  # entries read of one folder or tree; with more the call asks
_GLOB_BUDGET = 200_000  # for one command: a folder entry read costs 1, a matched entry looked at 100 (about 2 s)
_GLOB_LEFT: ContextVar[list[int] | None] = ContextVar("rge_glob_left", default=None)


def _glob_queries(op: str, cwd: str | None, config: PathConfig, bash: bool, folders: bool, tree: bool = False,
                  exclude: tuple[str, ...] = (), include: tuple[str, ...] = ()) -> list[Query]:
    """Expand a wildcard delete/move operand against disk; matched docs/protected/instruction items count as deleted.

    `folders`: include matched dirs, not only files. `tree`: match names recursively (`del /s`, `-Include -Recurse`).
    """
    dialect = _dialect(bash)
    if not _WILDCARD.search(op) or (bash and op.strip()[:1] in "\"'" and op.strip()[-1:] in "\"'"):
        return []
    parts = _prep_path(op, cwd, config, bash).replace("\\", "/").split("/")
    k = next((i for i, x in enumerate(parts) if _WILDCARD.search(x)), None)
    if k is None:
        return []
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    base = normalize_path("/".join(parts[:k]) + ("/" if k else "") or ".", cwd, ws)
    if not base:
        return []
    base = base.rstrip("/")
    if base.startswith("//"):
        return []  # a network share: RGE does not wait for it
    left = _GLOB_LEFT.get() or [_GLOB_BUDGET]
    too_many = Query("script_uninspected", "ANY", "too many wildcards to check")
    if left[0] <= 0:
        return [too_many]
    cut = False  # the limit ran out on the way: what was found still counts, and the rest asks
    keys = _zone_keys(config)
    roots = [w.rstrip("/").lower() + "/" for w in config.workspace_roots]

    def named(name: str, pats: tuple[str, ...]) -> bool:
        return any(fnmatch.fnmatchcase(name.lower(), "*" if p == "*.*" and dialect == "cmd" else p.lower()) for p in pats)

    hits: list[str] = []
    if tree:
        seen = 0
        for zone in dict.fromkeys(z.rstrip("/") for z in _zone_dirs(config) if z):
            if (base + "/").startswith(zone + "/"):
                zone = base
            elif not (zone + "/").startswith(base + "/"):
                continue
            for folder, _, files in os.walk(zone):
                seen += len(files) + 1
                hits += [f"{folder}/{f}" for f in files if named(f, include or (parts[-1],)) and not named(f, exclude)]
                if seen > _MAX_GLOB_NAMES:
                    cut = True
                    break
        left[0] -= seen
        hits = sorted(dict.fromkeys(hits), key=lambda h: not _CONFIG_NAME.fullmatch(h.rsplit("/", 1)[-1].lower()))
        hits = hits[:_MAX_GLOB_HITS]
    else:
        hits = [base]
        for x in parts[k:]:
            if x in ("", "."):
                continue
            found: list[str] = []
            for folder in hits:
                if left[0] <= 0:
                    cut = True
                    break
                if not _WILDCARD.search(x):
                    if os.path.lexists(f"{folder}/{x}"):
                        found.append(f"{folder}/{x}")
                    continue
                try:
                    with os.scandir(folder + "/") as entries:
                        names = list(itertools.islice(entries, _MAX_GLOB_NAMES))
                        left[0] -= len(names)
                        cut = cut or len(names) == _MAX_GLOB_NAMES
                        found += [f"{folder}/{e.name}" for e in names if named(e.name, (x,)) and not (bash and e.name[0] == "." and x[0] != ".")]
                except OSError:
                    continue
            hits = sorted(found, key=lambda h: not (h.rsplit("/", 1)[-1].lower() in keys or any(
                r.startswith(h.lower() + "/") for r in roots)))[:_MAX_GLOB_HITS]
        hits = [h for h in hits if not named(h.rsplit("/", 1)[-1], exclude)
                and (not include or named(h.rsplit("/", 1)[-1], include)) and (folders or not os.path.isdir(h))]
    left[0] -= 100 * len(hits)
    out = [q for h in hits for q in _delete(h, cwd, config, False) if q.resource in _CLASS_NAMES or q.resource == "ANY"]
    return [*out, too_many] if cut else out


_LISTING_MAX = 30_000  # entries looked at for one filtered listing
_LISTING_SECONDS = 1.0  # and the time for it
_LISTING_SWITCH = re.compile(r"(?i)-(?:file|di(?:r\w*)?|fo\w*|n\w*|h\w*|rea\w*|sy\w*|s|r|re|rec\w*|a[dfhrs])")


def _listing_words(tokens: list[str]) -> list[str]:
    """A `Get-ChildItem` call without its switches and without `-Depth` / `-Attributes` and their values, so that
    `-File -Filter x` and `-dep 2` are not read as a parameter with a value or a folder named 2."""
    out: list[str] = []
    k = 0
    while k < len(tokens):
        t = tokens[k]
        if k and re.match(r"(?i)-(?:dep\w*|at\w*)(?::|$)", t):
            k += 1 if ":" in t else 2
            continue
        if not k or not _LISTING_SWITCH.fullmatch(t):
            out.append(t)
        k += 1
    return out


_STAR_FOLDER = re.compile(r"(?:(?<=[^/\\*?\[\]])[/\\]|^(?:\.[/\\])?)\*$")  # `*`, `.\*`, `src/*`: items of that dir


def _star_folder(v: str) -> str | None:
    """The folder whose items `'src/*'` lists, with or without quotes; None for any other path."""
    m = _STAR_FOLDER.search(_unquote(v))
    return (_unquote(v)[:m.start()] or ".") if m else None


def _listed_as(name: str, pattern: str, filtered: bool) -> bool:
    """Does the pattern list this name? ``filtered``: `-Filter` is matched by Windows itself, which also compares the
    short names of old programs: `a*` finds `.agents` (AGENTS~1) and `*.htm` finds `x.html`."""
    p = pattern.lower()
    names = [name.lower()] + ([name.lower().lstrip(".")] if filtered else [])
    pats = [p] + ([p + "*"] if filtered and re.search(r"\.[^.*?]{3}$", p) else [])
    return any(fnmatch.fnmatchcase(n, x) for n in names for x in pats)


def _filtered_listing(verb: str, tokens: list[str], named: dict[str, str], roots: list[str], cwd: str | None,
                      config: PathConfig, rest: list[str]) -> list[str] | None:
    """Resolve `Get-ChildItem -Filter/-Include` results fed to a pipeline writer; returns None if uncertain."""
    if verb not in ("get-childitem", "gci", "ls", "dir") or _DIALECT.get() != "ps" or not {"filter", "include"} & set(named):
        return None
    pats = [_unquote(x) for x in (_ps_array_items(named["filter"]) if "filter" in named else
                                  _ps_array_items(named.get("include", "")))]
    if not pats or any(not p or re.search(r"[$`(){}@\\/?\[~]", p) or p in ("*", "*.*", ".*") or p.endswith(".")
                       for p in pats):  # `?` and `[!a]` mean other things to Windows than to Python
        return None
    deep = any(re.match(r"(?i)-(?:r(?!ea)|dep|s$)", t) for t in tokens[1:])  # -Depth searches subdirs; -s is -Recurse
    star = [r for r in roots if _star_folder(r)]
    kind = items_reach_a_writer(rest)
    if not deep and "filter" not in named and (not star or star != roots) or kind is None:
        return None
    roots = [_star_folder(r) or r for r in roots]
    places = [(r, deep) for r in roots or ["."]]
    if kind == "name":  # `ri $_.Name`, and `ri $_` in Windows PowerShell, look in the current folder
        places.append((".", False))
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    zones = [z.rstrip("/").lower() + "/" for z in _zone_dirs(config) if z]
    names = {n.lower() for n in (*config.protected_names, *config.instruction_names)}
    hits: list[str] = []
    seen, end = 0, time.monotonic() + _LISTING_SECONDS
    left = _GLOB_LEFT.get() or [_GLOB_BUDGET]
    if left[0] < 1_000:
        return None
    here = normalize_path(ws, None, ws).rstrip("/").lower() + "/"
    for root, below in places:
        base = normalize_path(_prep_path(root, cwd, config, False), cwd, ws).rstrip("/")
        if not base or base.startswith("//") or _WILDCARD.search(root) or classify_path(base, cwd, config) in _CLASS_SET:
            return None
        if not (base.lower() + "/").startswith(here) and not here.startswith(base.lower() + "/"):
            return None  # a folder that has nothing to do with the project: not searched
        inside: set[str] = set()  # folders that match, and everything below them
        for folder, dirs, files in os.walk(base):
            folder = folder.replace("\\", "/")
            seen += len(dirs) + len(files) + 1
            if seen > min(_LISTING_MAX, left[0] // 5) or time.monotonic() > end:
                left[0] -= 5 * seen
                return None
            for name in (*dirs, *files):
                low, full = name.lower(), f"{folder}/{name}"
                if folder not in inside and not any(_listed_as(low, p, "filter" in named) for p in pats):
                    continue
                inside.add(full)
                parts = full[len(base):].lower().strip("/").split("/")
                if names & set(parts) or any((full.lower() + "/").startswith(z) for z in zones):
                    hits.append(full)
            if not below:
                break
    left[0] -= 5 * seen
    return hits + [_join(r, p) for r in (roots or ["."]) for p in pats]


# Local script inspection

_SCAN: ContextVar[dict[str, Any] | None] = ContextVar("rge_script_scan", default=None)
_TEST_RUNNER_MODULES = frozenset({"pytest", "unittest", "doctest", "py.test"})
_CONTENT_READERS = frozenset({"get-content", "gc", "cat", "type"})
_PS_FILE_SWITCHES = frozenset({"-f", "-fi", "-fil", "-file"})
_BASH_VALUE_OPTS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_PS_VALUE_SWITCHES = ("executionpolicy", "windowstyle", "outputformat", "inputformat", "version", "psconsolefile",
                      "configurationname", "workingdirectory", "settingsfile", "custompipename", "configurationfile",
                      "encodedarguments")


def _shell_reads_stdin(verb: str, tokens: list[str]) -> bool:
    """True when a shell has no script argument (so it reads stdin); bash `-s` always reads stdin."""
    toks = _extract_redirects(tokens)[1]
    i = 1
    while i < len(toks):
        t = toks[i].strip("'\"")
        low = t.lower()
        if verb in ("bash", "sh", "zsh", "dash"):
            if re.match(r"^-[a-zA-Z]*s[a-zA-Z]*$", t):
                return True
            if t in _BASH_VALUE_OPTS:
                i += 2
                continue
            if t.startswith(("-", "+")):
                i += 1
                continue
            return False
        if verb == "cmd":
            if not t.startswith("/"):
                return False
            i += 1
            continue
        if low.startswith("/"):
            low = "-" + low[1:]
        if not low.startswith("-"):
            return False
        name = low[1:]
        base, _, attached = name.partition(":")
        if "-" + base in _PS_FILE_SWITCHES:  # `-File:x.ps1`; `-File -` reads stdin
            operand = attached if attached else (toks[i + 1].strip("'\"") if i + 1 < len(toks) else "")
            return operand == "-"
        if ":" not in name and name and (name == "ep" or name in ("w", "v", "o") or (
                len(name) >= 2 and any(v.startswith(name) for v in _PS_VALUE_SWITCHES))):
            i += 2
            continue
        i += 1
    return True


def _printf_text(fmt: str, args: list[str]) -> str | None:
    """Expand `printf FORMAT ARGS` for literal `%s`/`%d`/`%i`/`%b`/`%%`; returns None on other specifiers."""
    if "%" in re.sub(r"%%|%[sdib]", "", fmt):  # `%%` is a literal percent sign
        return None
    parts = re.split(r"(%%|%[sdib])", fmt)
    n_spec = sum(1 for x in parts if x in ("%s", "%d", "%i", "%b"))
    out: list[str] = []
    rest, rounds = list(args), 0
    while True:
        for x in parts:
            if x == "%%":
                out.append("%")
            elif x in ("%s", "%d", "%i", "%b"):
                v = rest.pop(0) if rest else ""
                out.append(_printf_unescape(v) if x == "%b" else v)
            else:
                out.append(_printf_unescape(x))
        rounds += 1
        if not rest or not n_spec:
            break
        if rounds >= 64:
            return None  # never a silent cut
    return "".join(out)


_PRINTF_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v",
               "e": "\x1b", '"': '"', "'": "'"}


def _printf_unescape(text: str) -> str:
    """Decode printf backslash escapes (`\\n`, `\\t`, `\\xHH`, `\\u`, `\\U`, `\\NNN` / `\\0NNN`)."""
    def one(m: "re.Match[str]") -> str:
        e = m.group(1)
        if e[0] in "xuU" and len(e) > 1:  # `\x` without hex digits stays as written
            cp = int(e[1:], 16)
            return chr(cp) if cp <= 0x10FFFF else "\\" + e  # clamp invalid codepoints
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        return _PRINTF_ESC.get(e, "\\" + e)
    return re.sub(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0?[0-7]{1,3}|.)", one, text)


class _InexactText(str):
    """Pipeline text with a placeholder where a variable expands: read for what it shows, and it also asks."""


_EXPANSION = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_?][\w:]*|`[^`]*`")


def _echo_text(verb: str, tokens: list[str], dialect: str) -> str | None:
    """Literal text `echo`/`Write-Output`/`printf`/`print` sends down a pipeline, or None on subexpressions."""
    args = tokens[1:]
    escapes = False
    if verb == "write-output" or (dialect == "ps" and verb == "echo"):
        args = [a for a in args if a.lower() not in ("-inputobject", "-noenumerate")]
    elif verb == "print":  # zsh `print`; options other than -r/-n are not followed
        escapes = True  # like `echo -e` unless -r (raw)
        ended = False
        while args and re.fullmatch(r"-[rn]+|--", args[0]):
            if args[0] == "--":  # words after `--` are text, not options
                args, ended = args[1:], True
                break
            if "r" in args[0]:
                escapes = False
            args = args[1:]
        if not ended and args and args[0].startswith("-"):
            return None
    elif verb == "echo":
        while args and re.fullmatch(r"-[neE]+", args[0]):
            for ch in args[0][1:]:  # `-e -n` keeps -e, a later -E clears it
                escapes = True if ch == "e" else (False if ch == "E" else escapes)
            args = args[1:]
    if not args:
        return "" if verb != "printf" else None  # `echo | bash` sends an empty line
    exact = True
    words: list[str] = []
    for a in args:
        single = len(a) >= 2 and a[0] == a[-1] == "'"
        if not single and re.match(r"[(@]", a):
            return None  # a subexpression: nothing literal to read
        if not single and re.search(r"[$`]", a):
            # `echo "echo $HOME > .claude/x" | bash` still writes .claude/x
            a = _EXPANSION.sub("X", a)
            exact = False
        words.append(a)
    # Strip one pair of outer quotes while keeping inner whitespace.
    vals = [a[1:-1] if len(a) >= 2 and a[0] == a[-1] and a[0] in "'\"" else a for a in words]
    if verb == "printf":
        if vals and vals[0] == "--":  # `printf -- FORMAT`
            vals = vals[1:]
        out = _printf_text(vals[0], vals[1:]) if vals else ""
    else:
        text = ("\n" if dialect == "ps" else " ").join(vals)
        out = _printf_unescape(text) if escapes else text
    return out if out is None or exact else _InexactText(out)
_CLASS_NAMES = {"DocsDir", "Protected", "AgentInstructions"}


# Literal content from a plain creator in this statement (`cat > f <<'EOF'`, `Set-Content f @'...'@`), else None.
_PENDING_CONTENT: ContextVar[str | None] = ContextVar("rge_pending_content", default=None)
# statement text -> heredoc body, for Claude Code Bash statements that are plain heredoc creators
_HEREDOC_CREATORS: ContextVar[dict[str, str] | None] = ContextVar("rge_heredoc_creators", default=None)
# the pending content counts only if the target does not exist yet (a creator after an && step that may fail)
_PENDING_ABSENT: ContextVar[bool] = ContextVar("rge_pending_absent", default=False)


def _note_written(p: str, cwd: str | None, config: PathConfig) -> None:
    st = _SCAN.get()
    if st is None or not p:
        return
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    n = normalize_path(p, cwd, ws)  # UNC and remote paths are normalised without touching them (paths.py)
    # A bare directory destination (`Copy-Item x .`) names no file; recording the cwd or workspace root would make
    # every later script "written earlier".
    if n and n not in (normalize_path(cwd or ws, None, ws), normalize_path(ws, None, ws)):
        st["written"].append(n)
        count = st.setdefault("count", {})
        count[n] = count.get(n, 0) + 1
        content = _PENDING_CONTENT.get()
        if content is not None and _PENDING_ABSENT.get() and os.path.lexists(n):
            content = None  # the creator may be skipped and the existing file run instead
        # one creator with literal content, and no other write to the path so far
        st.setdefault("contents", {})[n] = content if count[n] == 1 and content is not None else None
        st.setdefault("created_at", {})[n] = len(st["written"])  # writes after this index can replace it


def _written_text(path: str, config: PathConfig) -> str | None:
    """Literal content written to `path` earlier in this command, or None (later rewrites are caught by _scan_finish)."""
    st = _SCAN.get()
    if st is None:
        return None
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    n = normalize_path(path, None, ws)
    text = st.get("contents", {}).get(n)
    if text is None or len(text.encode("utf-8", "replace")) > 256 * 1024:
        return None
    written = st.get("written", [])
    after = written[st.get("created_at", {}).get(n, 0):]
    if any(w != n and n.startswith(w.rstrip("/") + "/") for w in after):
        return None  # e.g. `mv x.py tools` after creator writes into the script's folder
    st.setdefault("used", {}).setdefault(n, len(written))
    return text


def _scan_finish(st: dict[str, Any] | None) -> list[Query]:
    """Prompt if a script checked from its creating statement is written again later in the same command."""
    if not st:
        return []
    out: list[Query] = []
    written = st.get("written", [])
    for n, seen in st.get("used", {}).items():
        if any(w == n or n.startswith(w.rstrip("/") + "/") for w in written[seen:]):
            out.append(Query("script_uninspected", "ANY", f"{n.rsplit('/', 1)[-1]}: written again in this command"))
    return out


def _ps_literal_content(tok: str | None) -> str | None:
    """Text of a PowerShell single-quoted literal or `@'...'@` here-string token, or None."""
    if tok is None:
        return None
    t = tok.strip()
    if t.startswith("@'") and t.endswith("'@"):
        body = t[2:-2]
        nl = body.find("\n")
        if nl < 0 or body[:nl].strip():
            return None
        body = body[nl + 1 :]
        return body[:-1] if body.endswith("\n") else body
    if len(t) >= 2 and t[0] == t[-1] == "'" and "'" not in t[1:-1].replace("''", ""):
        return t[1:-1].replace("''", "'")
    return None


def _file_literals(strings: tuple[str, ...], config: PathConfig, scan_all: bool, inside: bool = False) -> list[str]:
    """Literals worth a mention scan: those that name a docs/protected keyword (all of them when the script runs
    with its cwd inside docs/protected, where a bare 'a.md' already lands there)."""
    keys = _zone_keys(config)
    out: list[str] = []
    for s in strings:
        if len(s) > 4000:
            s = s[:4000]
        if scan_all or (inside and ".." in s) or any(k in s.lower() for k in keys):
            out.append(s)
    return out


def _strip_comments(text: str, lang: str) -> str:
    """Comment lines are not commands (a '# see docs/a.md' line would otherwise be a mention)."""
    if lang == "ps":
        text = _ps_strip_block_comments(text)  # `"<#"` in a string is not a comment
    keep: list[str] = []
    for ln in text.splitlines():
        s = ln.strip()
        if lang in ("ps", "sh") and s.startswith("#"):
            continue
        if lang == "cmd" and (s.startswith("::") or re.match(r"(?i)^@?rem(\s|$)", s)):
            continue
        keep.append(ln)
    return "\n".join(keep)


def _ps_strip_block_comments(text: str) -> str:
    """PowerShell `<# ... #>` comments outside quotes and here-strings (newlines kept)."""
    out: list[str] = []
    i, n, q = 0, len(text), None
    while i < n:
        c = text[i]
        if q:
            out.append(c)
            if c == "`" and q == '"' and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if text.startswith(("@'", '@"'), i):
            end = _here_string_end(text, i)
            out.append(text[i:end])
            i = end
            continue
        if c in "'\"":
            q = c
            out.append(c)
            i += 1
            continue
        if text.startswith("<#", i):
            j = text.find("#>", i + 2)
            j = n if j < 0 else j + 2
            out.append(" " + "\n" * text.count("\n", i, j))
            i = j
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;"):  # a line comment: `<#` inside it opens nothing
            j = text.find("\n", i)
            j = n if j < 0 else j
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _contentize(found: list[Query], label: str, definite: bool = False) -> list[Query]:
    """Convert script content findings to `script_write` (keeping `write_file`/`delete_file` on Protected when `definite`)."""
    out: list[Query] = []
    seen: set[str] = set()
    for q in found:
        if q.action in ("write_file", "delete_file"):
            if definite and q.resource == "Protected":
                kept = Query(q.action, q.resource, label)
                if kept not in out:
                    out.append(kept)
                if "Protected" not in seen:  # keep script_write so script-only rules still match
                    seen.add("Protected")
                    out.append(Query("script_write", "Protected", label))
                continue
            if q.resource in _CLASS_NAMES and q.resource not in seen:
                seen.add(q.resource)
                out.append(Query("script_write", q.resource, label))
            continue
        out.append(q)
    return out


def _inspect_queries(raw: str, lang: str, cwd: str | None, config: PathConfig, bash: bool, depth: int) -> list[Query]:
    from rge.agy import script_scan

    st = _SCAN.get()
    if st is None:
        return []
    label = _clean_str(_unquote(raw))[:160]
    if depth >= 3:
        return [Query("script_uninspected", "ANY", f"{label}: nested too deep")]  # never a silent allow
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    from rge.agy.paths import _base_dir

    # same base rule as path classification: blank -> workspace root; relative -> joined to it and clamped
    base = _base_dir((cwd or "").strip() or None, ws)
    if base is None:  # the cwd climbs above the workspace: the script's folder is unknown
        return [Query("script_uninspected", "ANY", f"{label}: working folder unknown")]
    written: list[str] = st["written"]

    def was_written(path: str) -> bool:
        if not written:
            return False
        n = normalize_path(path, None, ws)
        return bool(n) and any(n == w or n.startswith(w.rstrip("/") + "/") for w in written)

    from rge.agy import script_flow

    keys = _zone_keys(config)
    scan_all = bool(cwd) and classify_path(cwd, None, config) in _CLASS_SET
    inside = _runs_in_claude(cwd, config)
    ws_norm = normalize_path(ws, None, ws).rstrip("/") if ws else ""

    def is_zone(v: str) -> bool:
        return scan_all or (inside and ".." in v) or any(k in v.lower() for k in keys)

    def is_root(v: str) -> bool:
        # the workspace root or an ancestor (walking `..` comes back down into docs)
        n = normalize_path(v or ".", base, ws).rstrip("/")
        return bool(n) and bool(ws_norm) and (n == ws_norm or ws_norm.startswith(n + "/"))

    zc_cache: dict[str, str] = {}

    def zone_class(v: str) -> str:
        # Match the classification _finding_queries applies to a finding's value.
        if v not in zc_cache:
            qs = _scan_mentions(["python", v], '"' + v.replace('"', " ") + '"', cwd, config, bash)
            cls = sorted({q.resource for q in qs if q.resource in _CLASS_NAMES})
            fb = ",".join(_bare_zone_classes(v, config)) if not cls else ""
            # Include fallback prefix so fallback values never hide resolved ones of the same class.
            zc_cache[v] = ",".join(cls) or ("var" if re.search(r"\$\{?\w|%\w+%", v) else ("fb:" + fb if fb else ""))
        return zc_cache[v]

    moved: list[str] = []  # Python sources that change the folder: their relative paths start there

    def flow(path: str, src: str, has_sink: bool) -> Any:
        if re.search(r"\bcwd\s*=", src) or (has_sink and re.search(r"\bchdir\s*\(", src)):
            moved.append(src)
        elif inside and has_sink and re.search(r"\bpardir\b|dirname\s*\(|\.parents?\b", src):
            moved.append(src)
        return script_flow.analyze(src, path, is_zone, is_root, base, has_sink, zone_class)

    flow_tok = script_scan.FLOW.set(flow)
    try:
        res = script_scan.inspect(_unquote(raw), lang, base, st["budget"], was_written,
                                  lambda p: _written_text(p, config))
    except Exception as exc:  # a failed read must not become an adapter-error deny
        return [Query("script_uninspected", "ANY", f"{label}: {exc.__class__.__name__}")]
    finally:
        script_scan.FLOW.reset(flow_tok)
    if res.status == "skip":
        return []
    if res.status == "missing":
        if res.path and was_written(res.path):
            return [Query("script_uninspected", "ANY", f"{label}: written earlier in this command")]
        return []
    if res.status == "uninspected":
        return [Query("script_uninspected", "ANY", f"{label}: {res.reason}")]
    if res.path:  # a later write to a script that ran (e.g. a loop) prompts
        st.setdefault("used", {}).setdefault(normalize_path(res.path, None, ws), len(st.get("written", [])))
    found: list[Query] = []  # read command by command: definite
    for nested in res.nested:
        found.extend(_classify_shell(nested, cwd, config, depth + 1, bash))
    line_ev: dict[str, str] = {}
    if res.text is not None:
        text = _strip_comments(res.text, res.lang)
        if res.lang == "cmd":  # e.g. `del do^cs\a.md` in a .bat file
            text = "\n".join(_strip_carets(ln) for ln in text.split("\n"))
        child_dialect = {"sh": "bash", "cmd": "cmd"}.get(res.lang or "", "ps")
        text_found = _run_child(text, cwd, config, depth + 1, child_dialect, {})
        found.extend(text_found)
        line_ev = _shell_line_evidence(res.text, res.lang, res.path or raw, text_found, cwd, config, depth,
                                       child_dialect, ws)
    if any(_climbs_to_switch(src, list(res.strings), config, inside) for src in moved) or (
            res.source and res.sink and _CLIMB.search(res.source) and _climbs_to_switch(res.source, list(res.strings), config, inside)):
        found.append(Query("script_write", "Protected", f"{label}: a protected file in .claude"))
    if res.flowed:  # Python proof of read; each finding names the line and zone value
        capped = [Query("script_uninspected", "ANY", f"{label}: more findings than RGE keeps")] if \
            res.overflow else []  # a dropped finding must not turn into an allow
        return _contentize(found, label, definite=True) + _finding_queries(res.findings, cwd, config, bash, ws) + capped
    coarse: list[Query] = []
    if res.sink:
        lits = _file_literals(res.strings, config, scan_all, inside)
        if lits:
            text = " ".join('"' + s.replace('"', " ") + '"' for s in lits)
            coarse.extend(_scan_mentions([res.lang or "python", *lits], text, cwd, config, bash))
    out = list(dict.fromkeys(_contentize(found, label, definite=True) + _contentize(coarse, label)))
    if line_ev:
        out = [Query(q.action, q.resource, line_ev[q.resource]) if q.resource in line_ev and (
            q.action == "script_write" or (q.action in ("write_file", "delete_file") and q.display == label))
            else q for q in out]
    return out


_ONE_TEXT = re.compile(r""""[^"`]*"|'[^']*'""")  # not `"x">"file"`, which writes a file
_EVIDENCE_SECONDS = 1.0  # naming the line must not consume the hook's time budget


def _shell_line_evidence(src: str, lang: str | None, path: str, found: list[Query], cwd: str | None,
                         config: PathConfig, depth: int, dialect: str, ws: str) -> dict[str, str]:
    """Find the first script line per docs/protected class via prefix binary search (with script scanning off)."""
    want = sorted({q.resource for q in found if q.action in ("write_file", "delete_file") and q.resource in _CLASS_NAMES})
    lines = src.split("\n")
    if not want or len(lines) > 4096:
        return {}

    def hit(n: int, cls: str) -> Query | None:
        # Each evidence run uses its own item budget and dir set so it never spends the command's budget.
        lb = _LOOP_BUDGET.set([_LOOP_BUDGET_TOTAL])
        md = _MADE_DIRS.set(set(_MADE_DIRS.get() or ()))
        try:
            qs = _run_child(_strip_comments("\n".join(lines[:n]), lang), cwd, config, depth + 1, dialect, {})
        finally:
            _MADE_DIRS.reset(md)
            _LOOP_BUDGET.reset(lb)
        for k, q in enumerate(qs):
            if q.action in ("write_file", "delete_file") and q.resource == cls:
                # the workspace-relative path query that follows the class query names the file
                path_q = next((x for x in qs[k + 1 :] if x.action == q.action and x.resource not in _CLASS_NAMES
                               and x.resource != "ANY"), None)
                return Query(q.action, cls, path_q.display if path_q else q.display)
        return None

    out: dict[str, str] = {}
    tok = _SCAN.set(None)
    stop = time.monotonic() + _EVIDENCE_SECONDS
    try:
        for cls in want:
            lo, hi = 1, len(lines)
            if time.monotonic() > stop or hit(hi, cls) is None:
                continue
            while lo < hi:
                if time.monotonic() > stop:
                    return out
                mid = (lo + hi) // 2
                if hit(mid, cls) is not None:
                    hi = mid
                else:
                    lo = mid + 1
            q = hit(lo, cls)
            if q is None:
                continue
            what = q.display if q.display and q.display not in ("ANY", cls) else cls
            verb = "deleted" if q.action == "delete_file" else "written"
            text = f"{_rel_script(path, ws)} line {lo}: {what} {verb}"
            out[cls] = "".join(c if 32 <= ord(c) < 127 else "?" for c in text)[:160]
    except Exception:  # evidence is best effort; the decision is already made
        return out
    finally:
        _SCAN.reset(tok)
    return out


def _dest_children(dest: str, sources: list[str], cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    """For a copy/move into a directory, emit writes for `<dest>/<source_name>` when it changes resource class."""
    p = _prep_path(dest, cwd, config, bash)
    if not p:
        return []
    raw = _unquote(dest)
    ws_root = config.workspace_roots[0] if config.workspace_roots else ""
    ap = normalize_path(p, cwd=cwd, workspace_root=ws_root)  # command's folder, not the hook's
    from rge.agy.paths import _drive_is_remote

    remote = ap.startswith("//") or p.replace("\\", "/").startswith("//") or (  # never probe a UNC path or remote drive
        len(ap) >= 2 and ap[1] == ":" and _drive_is_remote(ap[:2]))
    made = _MADE_DIRS.get() or set()  # `mkdir -p d && cp x d` copies into the created dir
    if not (raw.endswith(("/", "\\")) or (ap and (ap.rstrip("/") in made or (not remote and os.path.isdir(ap))))):
        return []
    dest_class = classify_path(p, cwd, config)
    out: list[Query] = []
    for s in sources:
        bare = s.strip()
        bare = bare[2:] if bare.startswith("@(") else bare.lstrip("(")
        bare = _unquote(bare.rstrip(")").strip())  # `@('a/settings.json')` names a/settings.json
        name = bare.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if not name or re.search(r"[*?\[$%`]", name) or name in (".", ".."):
            continue
        child = _join(dest, name)
        cp = _prep_path(child, cwd, config, bash)
        win_name = name.split(":", 1)[0].rstrip(". ").lower()  # `CLAUDE.md.`, `CLAUDE.md::$DATA`
        if cp and (classify_path(cp, cwd, config) != dest_class or win_name in config.instruction_names):
            out.extend(_write(child, cwd, config, bash))  # CLAUDE.md into docs/ stays AgentInstructions
    return out


_MAX_PIPE_EXTRA = 16  # extra listed items followed through a pipeline consumer


_WRITE_ACTIONS = frozenset({"write_file", "delete_file", "delete_recursive", "script_write", "script_uninspected",
                            "run_command_opaque"})


def _writes_any(qs: list[Query]) -> bool:
    """True if any query writes, deletes, or runs uninspected code (read-only blocks do not ask)."""
    return any(q.action in _WRITE_ACTIONS for q in qs)


def _zone_items(vals: list[str], cwd: str | None, config: PathConfig, bash: bool) -> list[str]:
    """Listed items in a zone, ordered Protected, then AgentInstructions, then DocsDir (so caps drop docs first)."""
    ranked = []
    for i, v in enumerate(vals):
        if v:
            rc = classify_path(_prep_path(v, cwd, config, bash), cwd, config)
            if rc in _CLASS_SET:
                ranked.append((2 if rc == DOCS_DIR else 1 if rc == AGENT_INSTRUCTIONS else 0, i, v))
    return [v for _, _, v in sorted(ranked)]


def _zone_keys(config: PathConfig) -> set[str]:
    keys = {d.lower() for d in config.docs_dir_names} | {".agent", ".gemini"}
    keys |= {n.lower() for n in config.protected_names}
    keys |= set(config.instruction_names)  # CLAUDE.md outside .claude has no folder key
    for d in (*config.governance_dirs, *config.hook_dirs, *config.claude_dirs):
        seg = d.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
        if seg:
            keys.add(seg)
    return keys


def _rel_script(file: str, ws: str) -> str:
    """The script path relative to the workspace (forward slashes), or its file name outside it."""
    path = file.replace("\\", "/")
    wsn = ws.replace("\\", "/").rstrip("/")
    return path[len(wsn) + 1 :] if wsn and path.lower().startswith(wsn.lower() + "/") else path.rsplit("/", 1)[-1]


def _evidence(f: Any, ws: str) -> str:
    """Format `tools/fix.py line 3: docs/README.md written by open()` as bounded ASCII without code text."""
    rel = _rel_script(f.file, ws)
    from rge.agy.script_flow import ROOT_ZONE

    zone = f.zone if len(f.zone) <= 80 else f.zone[:77] + "..."
    if f.zone == ROOT_ZONE:
        zone = "files under the project root"
    elif re.search(r"[;'\"()<>|&`\n]", f.zone):
        zone = "a text value"  # text literals are not copied into the prompt
    text = f"{rel} line {f.line}: {zone} {f.verb} {f.callee}"
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in text)[:160]


_CONFIG_NAME = re.compile(r"settings[^/\\]*\.json|hooks\.json|rge_hook\.cmd|rge\.agsl")
def _named_zone(segs: list[str], k: int, config: PathConfig) -> bool:
    """Does part ``k`` of a path whose start is unknown name a protected folder?"""
    if segs[k] == ".claude":
        return ".claude" in config.protected_names and _is_switch(segs[k + 1:])
    return segs[k] in {".agents", ".agent", ".gemini", ".rge", *config.protected_names}


def _only_free_claude(zone: str, config: PathConfig) -> bool:
    """`$x/.claude/skills/a.md`: the text names a `.claude` folder, but nothing in it that is protected."""
    segs = [x for x in re.split(r"[\\/]+", zone.lower()) if x]
    docs = {d.lower() for d in config.docs_dir_names}
    return ".claude" in segs and not any(_named_zone(segs, k, config) or s in docs for k, s in enumerate(segs))


def _bare_zone_classes(zone: str, config: PathConfig) -> list[str]:
    """Classify unexpanded path tails like `/.claude/x` (from `f"{root}/.claude/x"`) by folder/file name."""
    if not re.match(r"[\\/](?![\\/])", zone):
        return []  # only a tail left by an unknown start (one leading slash); drive, UNC and relative paths resolve
    segs = [x for x in re.split(r"[\\/]+", zone.lower()) if x]
    if any(_named_zone(segs, k, config) for k in range(len(segs))):
        return ["Protected"]  # before docs (`/docs/.claude/settings.json`)
    if segs and segs[-1] in config.instruction_names and not _in_claude_folder("/".join(segs)):
        return ["AgentInstructions"]
    return ["DocsDir"] if any(x in {d.lower() for d in config.docs_dir_names} for x in segs[:-1]) else []


_CLIMB = re.compile(r"""(['"])\.\.\1|\.\.[\\/]|[\\/]\.\.|dirname\s*\(|\.parents?\b|\bpardir\b""")


def _runs_in_claude(cwd: str | None, config: PathConfig) -> bool:
    """Is the working folder inside a `.claude` folder? Then `../settings.json` needs no `.claude` in the code."""
    if not cwd or ".claude" not in config.protected_names:
        return False
    full = normalize_path(cwd, None, config.workspace_roots[0] if config.workspace_roots else "")
    return bool(full) and _in_claude_folder(full.lower().rstrip("/") + "/x")


def _climbs_to_switch(code: str, literals: list[str], config: PathConfig, inside: bool = False) -> bool:
    """Inline code that climbs (`..`, parent) from a free part of `.claude`: does it name a file that is protected there, or
    delete or move a folder? `p.parent.mkdir()` for a new skill does neither."""
    if ".claude" not in config.protected_names or not (inside or re.search(r"\.claude(?![\w.-])", code, re.I)):
        return False
    parts = [re.split(r"[\\/]+", lit.strip().lower()) for lit in literals]
    if not re.search(r"\.claude(?![\w.-])", code, re.I):  # `sub/settings.json` is a file of the skill, `../settings.json` is not
        return any(_is_switch(rest[:1]) for rest in ([x for x in p if x not in ("", ".", "..")] for p in parts)
                   if rest and re.match(r"(?:settings|hooks|rge\.agsl)", rest[0]))
    segs = [x for p in parts if ".claude" not in p or ".." in p for x in p]  # a whole path without a climb was judged as it is
    return any(_is_switch([x]) for x in segs if re.match(r"(?:settings|hooks|rge\.agsl)", x)) or bool(
        re.search(r"\b(?:rmtree|rmSync|rmdirSync|renameSync|shutil\.move|os\.(?:rename|replace))\s*\(|\.rename\s*\(", code))


def _config_name_joined(code: str, literals: list[str]) -> bool:
    """True when a config filename literal is joined onto a path or opened for write in inline code."""
    for lit in literals:
        t = lit.strip()
        if not t:
            continue
        if not _CONFIG_NAME.fullmatch(t.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()):
            continue
        q = r"[rRbBuUfF]{0,2}(['\"])" + re.escape(lit) + r"\1"
        arg = r"(?:[^()]|\([^()]*\))*?"
        pre = r"(?:\+|/|(?:joinpath|with_name|format)\s*\(" + arg + r"|(?:PurePath|Path|join|resolve)\s*\(" + arg + \
            r",|%\s*\(" + arg + r")\s*"  # e.g. `'%s/%s' % (d, 'settings.json')`
        if re.search(pre + r"(?:\(\s*)*" + q, code) or re.search(q + r"\s*(?:\+|/(?![/*]))", code):
            return True  # e.g. `/ ('settings.json')`
        if re.search(r"open\s*\(\s*" + q + r"\s*,\s*(?:mode\s*=\s*)?[rRbBuU]{0,2}['\"][rbtU]*[wax+]", code):
            return True
    return False


def _sure_writer(f: Any) -> bool:
    """True when the script reader marked `f` as a literal value passed directly to a known writer/deleter."""
    return bool(getattr(f, "sure", False))


def _is_delete_callee(callee: str) -> bool:
    base = callee.split("(", 1)[0]
    return base.endswith(("unlink", "rmdir", "rmtree", "removedirs")) or base == "os.remove"


def _finding_queries(findings: tuple, cwd: str | None, config: PathConfig, bash: bool, ws: str) -> list[Query]:
    from rge.agy.script_flow import ROOT_ZONE

    out: list[Query] = []
    seen: set[tuple[str, str, str]] = set()
    for f in findings:
        surely = False
        if f.verb == "walked by" or f.zone == ROOT_ZONE:
            classes = ["DocsDir", "Protected", "AgentInstructions"]  # a walk of the project root reaches all three
        else:
            qs = _scan_mentions(["python", f.zone], '"' + f.zone.replace('"', " ") + '"', cwd, config, bash)
            classes = list(dict.fromkeys(q.resource for q in qs if q.resource in _CLASS_NAMES))
            if not classes and re.search(r"\$\{?\w|%\w+%", f.zone) and not _only_free_claude(f.zone, config):
                classes = ["Protected"]  # names a protected keyword behind a variable that was not expanded
            elif not classes:  # e.g. `os.environ['X'] + '/.claude/...'` folds to '/.claude/...'
                classes = _bare_zone_classes(f.zone, config)
            else:  # unfolded climbs are marked not sure by the reader
                surely = _sure_writer(f)
        ev = _evidence(f, ws)
        for cls in classes:
            # A sure write of a Protected place emits write_file/delete_file alongside script_write.
            sure_action = "delete_file" if _is_delete_callee(f.callee) else "write_file"
            actions = [sure_action, "script_write"] if surely and cls == "Protected" else ["script_write"]
            for action in actions:  # keep script_write so script-only rules still ask
                if (cls, ev, action) not in seen:
                    seen.add((cls, ev, action))
                    out.append(Query(action, cls, ev))
    return out


def _join(base: str, name: str) -> str:
    b = _unquote(base).rstrip("/\\")
    return _unquote(name) if not b or b == "." else f"{b}/{_unquote(name)}"


def _plain_array(inner: str) -> bool:
    """True when `@(...)` contains only quoted strings or variables with no unquoted parens (not a command)."""
    q = None
    for ch in inner:
        if q:
            q = None if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch in "()":
            return False
    items = [x.strip() for x in _split_list(inner)]
    return bool(items) and all(x[:1] in ("'", '"', "$") for x in items)


def _group_inner(t: str) -> str | None:
    t = t.strip()
    if t.startswith("@(") and t.endswith(")"):
        return t[2:-1]
    if t.startswith("(") and t.endswith(")"):
        return t[1:-1]
    return None


def _readable_group(t: str) -> bool:
    inner = _group_inner(t)
    return inner is not None and (_plain_array(inner) or bool(_group_lister_operands(inner)))


def _merge_ps_groups(tokens: list[str]) -> list[str]:
    """Join PowerShell `@(...)` / `(...)` groups split on spaces when they form a plain list or lister command."""
    out: list[str] = []
    group: list[str] = []
    depth_p = 0
    for tok in tokens:
        if not group and not re.match(r"@?\(\s*(?:['\"$]|" + _GROUP_LISTERS + r"|$)", tok, re.IGNORECASE):
            out.append(tok)
            continue
        group.append(tok)
        q = None
        for ch in tok:
            if q:
                q = None if ch == q else q
            elif ch in "'\"":
                q = ch
            elif ch == "(":
                depth_p += 1
            elif ch == ")":
                depth_p -= 1
        if depth_p <= 0:
            merged = " ".join(group)
            out.extend([merged] if _readable_group(merged) else group)
            group, depth_p = [], 0
    out.extend(group)  # never closed: the original tokens
    return out


_GROUP_LISTERS = r"(?:get-item|gi|get-childitem|gci|ls|dir|resolve-path|rvpa)\b"


def _group_lister_operands(inner: str) -> list[str] | None:
    """Return operands of `(Get-Item x, y)` (cached; >8 nested groups are ignored), or None for other commands."""
    got = _group_lister_cached(inner)
    return list(got) if got else None


@functools.lru_cache(maxsize=512)
def _group_lister_cached(inner: str) -> tuple[str, ...] | None:
    if inner.count("(") > 8:
        return None
    toks = _tokenize_statement(inner.strip())
    if not toks or not re.fullmatch(_GROUP_LISTERS, toks[0].lower()):
        return None
    named, pos = _parse_operands(_merge_ps_groups(toks), slash_flags=toks[0].lower() == "dir")
    vals = [x for t in ([named[k] for k in ("path", "literalpath") if k in named] + pos)
            for x in _ps_array_items(t)]  # e.g. `(Get-Item -LiteralPath @('a', 'b'))`
    return tuple(v.strip() for v in vals if v.strip()) or None


def _ps_array_items(tok: str) -> list[str]:
    """`@('a', 'b')` or `('a', 'b')` -> its items; `(Get-Item a)` -> a; anything else is split on commas as before."""
    t = tok.strip()
    inner = _group_inner(t)
    if inner is not None and _plain_array(inner):
        return [x.strip() for x in _split_list(inner) if x.strip()]
    if inner is not None:
        listed = _group_lister_operands(inner)
        if listed:
            return listed
    return [x for x in _split_list(t) if x.strip()]


def _split_list(tok: str) -> list[str]:
    """Split a PowerShell array argument `a,b` on commas outside quotes; a fully quoted token stays whole."""
    t = tok.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" and t[0] not in t[1:-1]:
        return [t]
    out, cur, q = [], "", None
    for ch in t:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur += ch
        elif ch == ",":
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x for x in (o.strip() for o in out) if x]


# Verbs that copy/move the named item itself; cmd copy/move/xcopy and robocopy copy folder contents.
_ROOT_DEST_VERBS = frozenset({"copy-item", "cpi", "cp", "move-item", "mi", "mv"})


def _is_claude_folder(p: str, cwd: str | None, config: PathConfig) -> bool:
    """Is this a `.claude` folder itself, not something in it?"""
    full = normalize_path(p, cwd, config.workspace_roots[0] if config.workspace_roots else "").rstrip("/")
    return ".claude" in config.protected_names and (full.endswith("/.claude") or full in config.claude_dirs)


def _is_local(full: str) -> bool:
    """A resolved path on this computer: a UNC path or remote drive is never probed (it can stall the hook)."""
    from rge.agy.paths import _drive_is_remote

    return bool(full) and not full.startswith("//") and not (full[1:2] == ":" and _drive_is_remote(full[:2]))


def _is_one_item(src: str, cwd: str | None, config: PathConfig, bash: bool) -> bool:
    """Is a copied source surely one item of that name? In PowerShell a folder may stand for its listed files
    (`gci tmp | Copy-Item -Destination .claude`), so there only an existing file counts."""
    full = normalize_path(_prep_path(src, cwd, config, bash), cwd, config.workspace_roots[0] if config.workspace_roots else "")
    return _is_local(full) and (os.path.isfile(full) or _DIALECT.get() == "bash" and os.path.isdir(full))


def _root_dest_targets(
    dest: str | None, sources: list[str], tokens: list[str], cwd: str | None, config: PathConfig, bash: bool
) -> list[str] | None:
    """When copy/move targets the workspace root or a `.claude` folder, return `<folder>/<source_name>` if all sources have
    literal names: `cp a.md .claude/` writes .claude/a.md, not the folder."""
    if not dest or not sources:
        return None
    gnu = _exe_basename(tokens[0]) in ("cp", "mv") if tokens else False
    for t in tokens:  # `cp --parents` keeps the source folders; `cp -T` / --no-target-directory copies contents
        tl = t.lower()
        if tl in ("--parents", "--no-target-directory") or (gnu and re.match(r"^-[a-zA-Z]{0,5}T[a-zA-Z]{0,5}$", t)):
            return None
    p = _prep_path(dest, cwd, config, bash)
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    claude = _is_claude_folder(p, cwd, config)
    full = normalize_path(p, cwd, ws) if claude else ""
    if _workspace_rel_path(p, cwd, config) != "" and not (claude and _is_local(full) and os.path.isdir(full)):
        return None
    if claude and any(not _is_one_item(s, cwd, config, bash) for s in sources):
        return None
    root = normalize_path(p, cwd, ws)  # resolved root (a bare `C:` or `..` dest is not a literal folder name)
    if not root:
        return None
    names: list[str] = []
    for src in sources:
        s = _unquote(src)
        # inner quotes, variables and subexpressions anywhere in the source (not only its last part) make the name
        # unknown, and a `$(...)` would run code the copy classification does not see
        if not s or any(c in s for c in "\"'$`(){}@"):
            return None
        if len(s) >= 2 and s[0].isalpha() and s[1] == ":" and not s[2:3] in ("/", "\\"):
            s = s[2:]  # drive-relative source `C:docs`: its own name follows the drive
        base = s.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        base = re.sub(r"[. ]+$", "", base) if base not in (".", "..") else base  # Windows drops trailing dots/spaces
        if not base or base in (".", "..") or base[0] == "@" or any(c in base for c in "*?[]$%`(){}:^~"):
            return None
        names.append(base)
    if not names:
        return None
    return [f"{root.rstrip('/')}/{n}" for n in names]


_FILL_VERBS = _ROOT_DEST_VERBS | {"copy", "move", "xcopy", "robocopy"}
_MAX_FILL = 10_000  # entries of a source tree looked at; with more the copy asks


def _tree_names(full: str, first: str, config: PathConfig) -> tuple[list[str], bool]:
    """The entries of a folder that match `first`, and deeper ones with a protected or instruction name. True: not all were seen."""
    out: list[str] = []
    left, stack = _MAX_FILL, [("", 0)]
    while stack:
        rel, depth = stack.pop()
        try:
            with os.scandir(f"{full}/{rel}") as entries:
                for e in entries:
                    left -= 1
                    if left < 0:
                        return out, True
                    name = e.name.lower()
                    if depth == 0 and not (first in ("*", "*.*") or fnmatch.fnmatchcase(name, first.lower())):
                        continue
                    if depth == 0 or name in config.protected_names or name == "claude.md":
                        out.append(rel + e.name)
                    if depth < 12 and name not in ("node_modules", ".git") and name not in config.protected_names and e.is_dir():
                        stack.append((f"{rel}{e.name}/", depth + 1))
        except OSError:
            return out, True
    return out, False


def _fill_targets(verb: str, dest: str | None, sources: list[str], tokens: list[str], cwd: str | None, config: PathConfig, bash: bool) -> tuple[list[str], bool] | None:
    """`cp -r app/. .`, `Copy-Item app\\* . -Recurse`: the content of a folder goes into the project folder. What it writes there, by the names
    on the disk, and whether RGE could not see all of it (a folder made in the same command). None: the copy is judged as before."""
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    if verb not in _FILL_VERBS or not dest or not sources or _workspace_rel_path(_prep_path(dest, cwd, config, bash), cwd, config) != "":
        return None
    if any(t.lower() in ("--parents", "--no-target-directory") or verb in ("cp", "mv") and re.match(r"^-[a-zA-Z]{0,5}T[a-zA-Z]{0,5}$", t) for t in tokens):
        return None
    out: list[str] = []
    unseen = False
    for src in sources:
        s = _unquote(src).replace("\\", "/")
        if not s or any(c in s for c in "\"'$`(){}@"):
            return None
        folder, _, last = s.rpartition("/")
        if verb in ("xcopy", "robocopy") and not _WILDCARD.search(last) or last == ".":
            folder, last = s, "*"
        elif not _WILDCARD.search(last):
            one = _root_dest_targets(dest, [src], tokens, cwd, config, bash) if verb in _ROOT_DEST_VERBS else None
            if one is None:
                return None
            out += one
            continue
        if _WILDCARD.search(folder):
            return None
        full = normalize_path(_prep_path(folder or ("/" if s.startswith("/") else "."), cwd, config, bash), cwd, ws).rstrip("/")
        if not _is_local(full):
            return None
        made = [w for w in (_SCAN.get() or {}).get("written", []) if w == full or w.startswith(full + "/")]
        names, cut = _tree_names(full, last, config) if os.path.isdir(full) else ([], True)
        # `git clone x app && cp -r app/. .`: an earlier step names the folder, so its files may be other ones by then
        before = str((_SCAN.get() or {}).get("command", "")).replace("\\", "/")
        here = re.search((r"(?i)\b(?:robo|x)copy\b[^;&|\n]*?" if verb in ("xcopy", "robocopy") else "") + re.escape(s), before)
        named = here is not None and full.rsplit("/", 1)[-1] in re.split(r"[^\w.-]+", before[: here.start()].lower())
        unseen = unseen or cut or bool(made) or named or not names
        out += [f"{ws.rstrip('/')}/{n}" for n in names]
    return out or [f"{ws.rstrip('/')}/new"], unseen


def _dirname(path: str) -> str:
    p = _unquote(path).replace("\\", "/").rstrip("/")
    return p.rsplit("/", 1)[0] if "/" in p else ""


def _runner_directory(prefix: list[str]) -> str | None:
    """The working directory a runner sets for its program: `uv --directory d`, `poetry -C d` / `--directory d`."""
    for i, t in enumerate(prefix):
        if t.startswith("--directory="):
            return t.split("=", 1)[1]
        if t in ("--directory", "-C") and i + 1 < len(prefix):
            return prefix[i + 1]
    return None


def _rge_admin(args: list[str]) -> list[Query]:
    """Treat mutating `rge` subcommands (`init`, `uninstall`, `cc install|uninstall|rules`, `logs prune`) as Protected writes."""
    words: list[str] = []
    for a in args:
        t = _unquote(a).lower()
        if t == "--":
            break
        if t in ("-h", "--help") or (len(t) > 3 and "--dry-run".startswith(t)):
            return []
        if t and not t.startswith("-"):
            words.append(t)
    sub = " ".join(words[: 2 if words[:1] in (["cc"], ["logs"]) else 1])
    if sub not in ("init", "uninstall", "cc install", "cc uninstall", "cc rules", "logs prune"):
        return []
    return [Query("write_file", "Protected", f"RGE's own files, changed by rge {sub}")]


_INSTALLERS = re.compile(r"pip[\d.]*|pipx|uv|poetry|pdm|pipenv|conda|mamba")


def _removes_rge(tokens: list[str]) -> list[Query]:
    """`pip uninstall rge-guard`, `uv remove rge-guard`: without its package RGE is off."""
    words = [_unquote(t).lower() for t in tokens]
    k = next((k for k, w in enumerate(words) if w in ("uninstall", "remove")), None)
    if not _INSTALLERS.fullmatch(_exe_basename(tokens[0])) or k is None or {"-h", "--help"} & set(words):
        return []
    named = any(re.fullmatch(r"rge[-_.]+guard(?:[^\w.-].*)?", w) for w in words[k + 1:])
    return [Query("delete_file", "Protected", "RGE's own package")] if named else []


def _strip_runner(tokens: list[str]) -> list[str]:
    """Drop ``uv run [opts] [--]``, ``poetry run``, ``pipenv run``, ``conda run [opts]``; ``uv run x.py`` -> python."""
    verb = _exe_basename(tokens[0])
    if verb not in _RUNNERS:
        return tokens
    k = 1
    while k < len(tokens) and tokens[k].startswith("-"):  # global flags before the subcommand (`uv --quiet run`)
        k += 2 if (tokens[k] in _RUNNER_VALUE_OPTS and "=" not in tokens[k]) else 1
    if k >= len(tokens) or tokens[k].lower() != _RUNNERS[verb]:
        return tokens
    k += 1
    while k < len(tokens):
        tok = tokens[k]
        if tok == "--":
            k += 1
            break
        if tok in ("-m", "--module") and k + 1 < len(tokens):  # `uv run -m pkg.mod` runs python -m
            return ["python", "-m", *tokens[k + 1 :]]
        if tok.startswith("-"):
            k += 2 if (tok in _RUNNER_VALUE_OPTS and "=" not in tok) else 1
            continue
        break
    rest = tokens[k:]
    if rest and _unquote(rest[0]).lower().endswith(".py") and _exe_basename(rest[0]) not in _PY_INTERPS:
        return ["python", *rest]
    return rest or tokens


def _parse_interpreter(tokens: list[str]) -> tuple[str, str | None, list[str]]:
    """Return (mode, payload, extra_args). mode: script | inline | module | stdin | info."""
    verb = _exe_basename(tokens[0])
    is_node = verb == "node"
    k = 1
    while k < len(tokens):
        tok = tokens[k]
        if tok == "--":
            k += 1
            break
        if is_node:
            if tok in ("-e", "--eval", "-p", "--print"):
                return "inline", tokens[k + 1] if k + 1 < len(tokens) else "", tokens[k + 2 :]
            if tok in ("-v", "--version", "-h", "--help", "-c", "--check"):
                return "info", None, []  # --check: syntax only, the script does not run
            if tok in _NODE_VALUE_OPTS:
                k += 2
                continue
            if tok.startswith("-"):
                k += 1
                continue
            break
        if tok in ("-V", "-VV", "--version", "-h", "--help", "-?"):
            return "info", None, []
        if tok.startswith("-c"):
            if len(tok) > 2:
                return "inline", tok[2:], tokens[k + 1 :]
            return "inline", tokens[k + 1] if k + 1 < len(tokens) else "", tokens[k + 2 :]
        if tok.startswith("-m"):
            if len(tok) > 2:
                return "module", tok[2:], tokens[k + 1 :]
            return "module", tokens[k + 1] if k + 1 < len(tokens) else "", tokens[k + 2 :]
        if tok == "-":
            return "stdin", None, tokens[k + 1 :]
        if tok[:2] in ("-X", "-W"):
            k += 1 if len(tok) > 2 else 2
            continue
        if tok.startswith("-"):
            k += 1
            continue
        break
    if k < len(tokens):
        return "script", tokens[k], tokens[k + 1 :]
    return "stdin", None, []


def _brace_blocks(stmt: str) -> list[str]:
    """Contents of the top-level ``{...}`` groups of a statement, outside quotes."""
    blocks: list[str] = []
    depth, start, in_q = 0, -1, None
    for idx, ch in enumerate(stmt):
        if in_q:
            if ch == in_q and not _escaped_quote(stmt, idx, in_q):
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "{":
            if depth == 0:
                start = idx + 1
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                blocks.append(stmt[start:idx])
    return blocks


def _here_body(tok: str) -> str:
    body = tok[2:]
    if body.endswith(("'@", '"@')):
        body = body[:-2]
    return body.strip("\r\n")


# Variable-set tracking, concatenation folding, cmd carets/for-loops, and Start-Process.
# Each tracked variable holds a set of possible literal values: unconditional top-level assignments replace it;
# conditional assignments (`&&`/`||`, pipelines, blocks, subshells) add alternatives. Paths are classified per
# combination (capped). Assignments with computed values clear unconditional variables.

# Shell dialect of the text being classified: "ps" (PowerShell), "cmd" or "bash". `bash=True` always means bash;
# "cmd" is set while classifying the command of `cmd /c` and batch files.
_DIALECT: ContextVar[str] = ContextVar("rge_dialect", default="ps")
# Remaining cmd for-loop body classifications for one top-level command (nested loops multiply).
_LOOP_BUDGET: ContextVar[list[int] | None] = ContextVar("rge_loop_budget", default=None)
# Folders `mkdir -p` makes earlier in one top-level command, shared with nested classifications.
_MADE_DIRS: ContextVar[set[str] | None] = ContextVar("rge_made_dirs", default=None)
_MAX_VALUES = 8  # alternatives kept per variable
_MAX_VALUE_LEN = 4096  # longer values are forgotten (e.g. !a! doubling)
_MAX_CANDIDATES = 64  # expansions of one statement (beyond: each value still appears once, and a prompt)


class _Cands(list):
    truncated = False

_MAX_LOOP_ITEMS = 32  # cmd for-loop items classified one by one
_LOOP_BUDGET_TOTAL = 128

_PS_ASSIGN = re.compile(
    r"^\s*(?:\[[\w.\[\], ]+\]\s*)*\$(?:\{(?P<b>[^}]+)\}|(?P<n>(?:[A-Za-z]+:)?[A-Za-z_]\w*))\s*(?P<op>\+=|=)(?!=)\s*(?P<v>.*)$",
    re.S | re.I,
)
_PS_SCOPE = re.compile(r"^(?:script|global|local|private|using):", re.I)
_CMD_SET = re.compile(r'^\s*set\s+(?P<sw>/[aApP]\s+)?(?P<q>")?(?P<n>[A-Za-z_][\w.-]*)=(?P<v>.*)$', re.S)
_BASH_ASSIGN = re.compile(r"^([A-Za-z_]\w*)(\+?)=(.*)$", re.S)
_BASH_DECL = frozenset({"export", "local", "declare", "typeset", "readonly"})
_PWD_TERM = re.compile(r"^(?:\$pwd|\$\{pwd\}|\(\s*(?:get-location|pwd|gl)\s*\))(?:\.path)?$", re.I)
_JOIN_START = re.compile(r"(?i)^\s*join-path\s")
_PS_VAR_RE = re.compile(r"\$\{([^}]+)\}|\$((?:[A-Za-z]+:)?[A-Za-z_]\w*)")
_BASH_VAR_RE = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")
_CMD_VAR_RE = re.compile(r"([%!])([A-Za-z_][\w.-]*)(?::(~-?\d+(?:,-?\d+)?|\*?[^=%!]+=[^%!]*))?\1")
_SIMPLE_VALUE = re.compile(r"^[\w.\\/:~-]*$")
_GLOB_VALUE = re.compile(r"^[\w.\\/:~*?\[\]-]*$")  # bash expands the wildcards of an unquoted $p


def _dialect(bash: bool) -> str:
    return "bash" if bash else _DIALECT.get()


def _var_key(name: str, dialect: str) -> str:
    if dialect == "bash":
        return name
    low = name.lower()
    return _PS_SCOPE.sub("", low) if dialect == "ps" else low


_INCOMPLETE = "\x00rge-incomplete"  # marks a value set that lost values: expanding it prompts


_MAX_LOOP_VALUES = 64  # a loop over literal items keeps them all, up to this many


def _set_values(known: dict[str, list[str]], key: str, vals: list[str], replace: bool, cap: int = _MAX_VALUES) -> None:
    kept = [v for v in vals if len(v) <= _MAX_VALUE_LEN]
    lost = len(kept) < len(vals)
    if not replace:
        cap = max(cap, len(known.get(key, [])))  # merging back a loop's list does not cut it
        kept = known.get(key, []) + kept
    if not kept and not lost:
        if replace:
            known.pop(key, None)
        return
    merged = list(dict.fromkeys(kept))
    if lost or len(merged) > cap or any(_INCOMPLETE in v for v in merged):
        merged = [v for v in merged if _INCOMPLETE not in v][: cap - 1] + [_INCOMPLETE]
    known[key] = merged


def _merge_vars(parent: dict[str, list[str]], child: dict[str, list[str]]) -> None:
    """A block, subshell or `$(...)` may or may not have run: its values are added as alternatives."""
    for k, vs in child.items():
        _set_values(parent, k, vs, replace=False)


def _child_env(known: dict[str, list[str]], src: str, dst: str) -> dict[str, list[str]]:
    """Variables a new process inherits: PowerShell `$env:X`; every cmd variable; bash variables (exported or not:
    conservative). Names are mapped to the child's dialect."""
    out: dict[str, list[str]] = {}
    for k, vs in known.items():
        if src == "ps":
            if not k.startswith("env:"):
                continue
            name = k[4:]
        else:
            name = k
        if dst == "ps":
            key = "env:" + name.lower()
        elif dst == "cmd":
            key = name.lower()
        else:
            key = name
        out[key] = list(vs)
    return out


def _bash_word_value(raw: str) -> str | None:
    """The value of a bash word made of literal parts ('a', "b", $'c', \\d, bare text), or None when it expands
    something at run time ($x, $(...), backticks)."""
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "'":
            j = raw.find("'", i + 1)
            if j < 0:
                return None
            out.append(raw[i + 1 : j])
            i = j + 1
        elif raw.startswith("$'", i):
            j, buf = i + 2, []
            esc = {"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"', "e": "\x1b", "E": "\x1b", "a": "\a",
                   "r": "\r", "b": "\b", "f": "\f", "v": "\v", "?": "?"}
            while j < n and raw[j] != "'":
                if raw[j] == "\\" and j + 1 < n:
                    em = re.match(r"x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)",
                                  raw[j + 1 :])
                    if em:  # \xHH, \uHHHH, \UHHHHHHHH, \NNN, \cX are decoded as bash does
                        if em.group(5) is not None:
                            buf.append(chr(ord(em.group(5)) & 0x1F))
                        else:
                            num = em.group(1) or em.group(2) or em.group(3)
                            code = int(num, 16) if num else int(em.group(4), 8)
                            buf.append(chr(code) if code <= 0x10FFFF else "?")
                        j += 1 + em.end()
                        continue
                    buf.append(esc.get(raw[j + 1], "\\" + raw[j + 1]))
                    j += 2
                else:
                    buf.append(raw[j])
                    j += 1
            if j >= n:
                return None
            out.append("".join(buf))
            i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            while j < n and raw[j] != '"':
                if raw[j] == "\\" and j + 1 < n and raw[j + 1] in '"\\$`':
                    buf.append(raw[j + 1])
                    j += 2
                    continue
                if raw[j] in "$`":
                    return None
                buf.append(raw[j])
                j += 1
            if j >= n:
                return None
            out.append("".join(buf))
            i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(raw[i + 1])
            i += 2
        elif c in "$`":
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


_HOME_VAR = re.compile(r"(?i)^\$(?:\{(?:env:(?:userprofile|home)|home)\}|(?:env:(?:userprofile|home)|home)(?![\w:]))(?=$|[\\/])")
_BASH_BASE_VAR = re.compile(r"^(\"?)\$(?:\{(HOME|USERPROFILE|PWD)\}|(HOME|USERPROFILE|PWD)(?!\w))")
_UNKNOWN_START = re.compile(r"\$(?:\([^()\"'`]*\)|\{[^{}\"'`]*\}|[\w:]+)[\\/][^\s\"'`;|&<>(){}]*")


def _zone_text(expr: str, config: PathConfig) -> str | None:
    """Bash `p="$root/.claude/x"` with an unknown `$root`: keep the text so a later write to "$p" still matches.

    Applied only when the path names a docs, protected, or instruction folder or file.
    """
    t = expr.strip().replace('"', "") if expr.count('"') in (0, 2) else ""
    if not _UNKNOWN_START.fullmatch(t):
        return None
    names = set(re.sub(r"^\$(?:\([^()]*\)|[^\\/]*)", "", t).lower().replace("\\", "/").split("/"))
    return t if names & _zone_keys(config) else None


def _bash_path_value(raw: str, base: str | None, config: PathConfig) -> str | None:
    """The value of an assigned bash word: literal text, or a path that starts with $HOME, $USERPROFILE or $PWD."""
    val = _bash_word_value(raw)
    if val is not None:
        return val
    m = _BASH_BASE_VAR.match(raw)
    if m:
        start = base if (m.group(2) or m.group(3)) == "PWD" else "~"
        tail = _bash_word_value(m.group(1) + raw[m.end():])
        if start is not None and tail is not None and tail[:1] in ("", "/", "\\"):
            return start + tail
    return _zone_text(raw, config)


def _occurrences(text: str, keys: set[str], dialect: str) -> list[tuple[int, int, str, str, str]]:
    """(start, end, value key, kind, cmd modifier) of references to known variables. PowerShell and bash: not inside
    single quotes, not escaped, not inside `{...}` blocks (classified on their own); kind is "dq" inside double
    quotes, "word" inside a larger word, "alone" for a whole word. cmd expands everywhere: `%x%` keys are "%x" (the
    value when the line was read, or later), `!x!` keys are "!x" (the value now)."""
    out: list[tuple[int, int, str, str, str]] = []
    n = len(text)
    if dialect == "cmd":
        for m in _CMD_VAR_RE.finditer(text):
            key = m.group(2).lower()
            if key in keys:
                out.append((m.start(), m.end(), m.group(1) + key, "cmd", m.group(3) or ""))
        return out
    bash = dialect == "bash"
    var_re = _BASH_VAR_RE if bash else _PS_VAR_RE
    i, in_double, brace = 0, False, 0
    while i < n:
        c = text[i]
        if not bash and not in_double and text.startswith("@'", i):
            i = _here_string_end(text, i)
            continue
        if not in_double and c == "'":
            if bash:
                if i > 0 and text[i - 1] == "$":
                    end = i + 1
                    while end < n and text[end] != "'":
                        end += 2 if text[end] == "\\" else 1
                else:
                    end = text.find("'", i + 1)
                    end = n if end < 0 else end
            else:
                end = i + 1
                while end < n and not (text[end] == "'" and text[end + 1 : end + 2] != "'"):
                    end += 2 if text[end] == "'" else 1
            i = end + 1
            continue
        if (bash and c == "\\") or (not bash and c == "`"):
            i += 2
            continue
        if c == '"':
            in_double = not in_double
            i += 1
            continue
        if not in_double and c == "{" and not (i > 0 and text[i - 1] == "$") and (
                not bash or i + 1 >= n or text[i + 1].isspace()):
            brace += 1
            i += 1
            continue
        if not in_double and c == "}" and brace:
            brace -= 1
            i += 1
            continue
        if c == "$" and not brace:
            m = var_re.match(text, i)
            if m:
                key = _var_key(m.group(1) or m.group(2), dialect)
                if key in keys:
                    if in_double:
                        kind = "dq"
                    else:
                        before = text[i - 1] if i > 0 else " "
                        after = text[m.end()] if m.end() < n else " "
                        alone = before in " \t(,=+;|" and after in " \t),+;|"
                        kind = "alone" if alone else "word"
                    out.append((i, m.end(), key, kind, ""))
                i = m.end()
                continue
        i += 1
    return out


def _cmd_modify(v: str, mod: str) -> str:
    """cmd `%x:~start,len%` substrings and `%x:old=new%` replacements."""
    if not mod:
        return v
    if mod.startswith("~"):
        nums = [int(x) for x in mod[1:].split(",")]
        start = nums[0] if nums[0] >= 0 else max(0, len(v) + nums[0])
        s = v[start:]
        if len(nums) > 1:
            s = s[: nums[1]] if nums[1] >= 0 else s[: max(0, len(s) + nums[1])]
        return s
    old, new = mod.split("=", 1)
    if old.startswith("*"):
        k = v.lower().find(old[1:].lower())
        return v if k < 0 or not old[1:] else new + v[k + len(old) - 1 :]
    return re.sub(re.escape(old), lambda _m: new, v, flags=re.I) if old else v


def _render(value: str, kind: str, mod: str, dialect: str, assign: bool) -> str:
    if dialect == "cmd":
        return _cmd_modify(value, mod)
    if kind == "dq":
        return value
    if dialect == "bash":
        if assign or _SIMPLE_VALUE.match(value) or _GLOB_VALUE.match(value):
            return value
        # unquoted: word splitting, and the result is data (never an operator)
        return " ".join("'" + w.replace("'", "'\\''") + "'" for w in value.split())
    if kind == "word" and _SIMPLE_VALUE.match(value):
        return value  # PowerShell argument mode: .\$d\a.md is one word
    return "'" + value.replace("'", "''") + "'"


def _expand_candidates(
    text: str,
    known: dict[str, list[str]],
    dialect: str,
    snapshot: dict[str, list[str]] | None = None,
    assign: bool = False,
) -> list[str]:
    """The text with known variables substituted, once per combination of their possible values (capped: beyond
    the cap, every single value of every variable still appears in some candidate)."""
    if not known and not snapshot:
        return [text]
    if dialect == "ps":  # $($a) is $a
        text = re.sub(
            r"\$\(\s*\$(\{[^}]+\}|(?:[A-Za-z]+:)?[A-Za-z_]\w*)\s*\)",
            lambda m: "${" + m.group(1).strip("{}") + "}" if _var_key(m.group(1).strip("{}"), "ps") in known else m.group(0),
            text,
        )
    if dialect == "ps" and "$(" in text and not assign:
        known = dict(known)
        i, n_sub = 0, 0
        while n_sub < 8:
            i = text.find("$(", i)
            if i < 0:
                break
            close = _match_paren(text, i + 1, False)
            if close < 0:
                break
            inner = text[i + 2 : close]
            vals = [_ps_value(c, None) for c in _expand_candidates(inner, known, "ps", assign=True)] if "$" in inner else []
            if vals and all(v is not None for v in vals):
                name = f"rge_sub{n_sub}"
                known[name] = [v for v in vals if v is not None][:_MAX_VALUES]
                repl = "${" + name + "}"
                text = text[:i] + repl + text[close + 1 :]
                i += len(repl)
                n_sub += 1
            else:
                i = close + 1
    keys = set(known) | (set(snapshot) if snapshot else set())
    occ = _occurrences(text, keys, dialect)
    if not occ:
        return [text]
    values: dict[str, list[str]] = {}
    for _, _, key, _, _ in occ:
        if key in values:
            continue
        if dialect == "cmd":
            name = key[1:]
            cur = known.get(name, [])
            values[key] = list(dict.fromkeys((snapshot or {}).get(name, []) + cur)) if key[0] == "%" else cur
        else:
            values[key] = known.get(key, [])
    incomplete = False
    if not assign:  # a value set that lost values cannot be listed in full
        for k in values:
            if any(_INCOMPLETE in v for v in values[k]):
                incomplete = True
                values[k] = [v for v in values[k] if _INCOMPLETE not in v]
    occ = [o for o in occ if values[o[2]]]
    if not occ:
        res0 = _Cands([text])
        res0.truncated = incomplete
        return res0
    order = [k for k in values if values[k]]
    total = 1
    for k in order:
        total *= len(values[k])
    truncated = total > _MAX_CANDIDATES
    if not truncated:
        combos = list(itertools.product(*(values[k] for k in order)))
    else:
        first = tuple(values[k][0] for k in order)
        combos = [first] + [first[:j] + (v,) + first[j + 1 :] for j, k in enumerate(order) for v in values[k][1:]]
    out: list[str] = []
    for combo in combos:
        val = dict(zip(order, combo))
        parts, last = [], 0
        for s, e, key, kind, mod in occ:
            parts.append(text[last:s])
            parts.append(_render(val[key], kind, mod, dialect, assign))
            last = e
        parts.append(text[last:])
        out.append("".join(parts))
    res = _Cands(dict.fromkeys(out))
    res.truncated = truncated or incomplete
    return res


def _split_plus(expr: str) -> list[str] | None:
    """Top-level `+` operands of a PowerShell expression (outside quotes and parentheses); None if unbalanced."""
    parts, cur, depth, q = [], [], 0, None
    i = 0
    while i < len(expr):
        c = expr[i]
        if q:
            cur.append(c)
            if c == q:
                if q == "'" and expr[i + 1 : i + 2] == "'":
                    cur.append("'")
                    i += 2
                    continue
                q = None
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c == "(":
            depth += 1
            cur.append(c)
        elif c == ")":
            depth -= 1
            cur.append(c)
        elif c == "+" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    if q or depth:
        return None
    parts.append("".join(cur))
    return parts


def _ps_literal(tok: str) -> str:
    """One PowerShell quoting layer removed: 'a''b' -> a'b, "x" -> x, bare text unchanged."""
    t = tok.strip()
    if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
        return t[1:-1].replace("''", "'")
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        # inside double quotes a backtick escapes the next character (`" is a quote)
        esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
        return re.sub(r"`(.)", lambda m: esc.get(m.group(1), m.group(1)), t[1:-1], flags=re.S)
    return t


def _join_path_value(body: str, cwd: str | None) -> str | None:
    """A literal `Join-Path` (named or positional -Path, -ChildPath, -AdditionalChildPath; quoted values with
    spaces): the joined path, or None."""
    toks = _tokenize_statement(body.strip())
    if not toks or toks[0].lower() != "join-path":
        return None
    path: str | None = None
    child: str | None = None
    extra: list[str] = []
    pos: list[str] = []
    k = 1
    while k < len(toks):
        t = toks[k]
        if t.startswith("-") and len(t) > 1:
            name, colon, att = t.lower().partition(":")
            if "-resolve".startswith(name) and len(name) > 1:
                k += 1
                continue
            val = t[len(name) + 1 :] if colon else (toks[k + 1] if k + 1 < len(toks) else None)
            k += 1 if colon else 2
            if val is None:
                return None
            if "-path".startswith(name) and len(name) > 1:
                path = val
            elif "-childpath".startswith(name) and len(name) > 1:
                child = val
            elif "-additionalchildpath".startswith(name) and len(name) > 1:
                extra.append(val)
            else:
                return None
            continue
        pos.append(t)
        k += 1
    if path is None and pos:
        path = pos.pop(0)
    if child is None and pos:
        child = pos.pop(0)
    extra.extend(pos)
    parts = [path, child, *extra]
    if any(p is None for p in parts):
        return None
    # a bare word argument is a string in PowerShell's command mode
    vals = [p if p is not None and re.fullmatch(r"[\w.\\/:~][\w.\\/:~-]*", p) else _ps_value(p, cwd)
            for p in parts if p is not None]
    if any(v is None for v in vals):
        return None
    out = vals[0] or ""
    for v in vals[1:]:
        out = out.rstrip("\\/") + "\\" + (v or "").lstrip("\\/")
    return out


def _ps_value(expr: str, cwd: str | None) -> str | None:
    """The string a literal PowerShell expression evaluates to: quoted literals, $PWD / ${PWD} / (Get-Location)
    (.Path), parenthesised literal expressions, a literal Join-Path, joined by `+`. None for anything else."""
    e = re.sub(r"^(?:\[[\w.]+\]\s*)+", "", expr.strip())
    if _PWD_TERM.match(e):
        return cwd
    if _HOME_VAR.fullmatch(e):
        return "~"
    while e.startswith("(") and _match_paren(e, 0, False) == len(e) - 1:
        e = e[1:-1].strip()
    if _JOIN_START.match(e):
        return _join_path_value(e, cwd)
    parts = _split_plus(e)
    if not parts:
        return None
    out = []
    for part in parts:
        t = re.sub(r"^(?:\[[\w.]+\]\s*)+", "", part.strip())
        if len(t) >= 2 and t[0] == "'" and t[-1] == "'" and "'" not in t[1:-1].replace("''", ""):
            out.append(t[1:-1].replace("''", "'"))
        elif len(t) >= 2 and t[0] == '"' and t[-1] == '"' and not re.search(r'[`"]|\$\(', t[1:-1]):
            inner = _HOME_VAR.sub("~", t[1:-1])
            if "$" in inner:
                inner = re.sub(r"\$\{pwd\}", "$pwd", inner, flags=re.I)
                if cwd is None or re.search(r"\$(?!pwd\b)", inner, re.I):
                    return None
                inner = re.sub(r"\$pwd\b", lambda _m: cwd, inner, flags=re.I)
            out.append(inner)
        elif _PWD_TERM.match(t) and cwd is not None:
            out.append(cwd)
        elif not out and _HOME_VAR.fullmatch(t):
            out.append("~")
        elif t.startswith("(") and _match_paren(t, 0, False) == len(t) - 1:
            v = _ps_value(t, cwd)  # e.g. ('do') + ('cs\a.md')
            if v is None:
                return None
            out.append(v)
        else:
            return None
    return "".join(out)


def _fold_concat(stmt: str, cwd: str | None) -> str:
    """Replace parenthesised literal expressions (`('do'+'cs')`, `(('do') + ('cs'))`, `('docs\\a.md')`,
    `($PWD.Path + '/docs/a.md')`, a literal `Join-Path`) by one single-quoted literal, outermost first. Text inside
    quotes and `$(...)` / `@(...)` are not changed."""
    if stmt.count("(") > 64:  # deeply nested text is left as it is (cost bound)
        return stmt
    for _ in range(8):
        changed = False
        out, i, q = [], 0, None
        while i < len(stmt):
            c = stmt[i]
            if q:
                out.append(c)
                if c == q:
                    q = None
                i += 1
                continue
            if stmt.startswith(("@'", '@"'), i):  # a here-string is text, whatever it contains
                end = _here_string_end(stmt, i)
                out.append(stmt[i:end])
                i = end
                continue
            if c in "'\"":
                q = c
                out.append(c)
                i += 1
                continue
            # `Name(...)`, `]::Method(...)`, `.Method(...)` are call arguments, not a value
            if c == "(" and not (i > 0 and (stmt[i - 1] in "$@])" or stmt[i - 1].isalnum() or stmt[i - 1] == "_")):
                close = _match_paren(stmt, i, False)
                if close > 0:
                    val = _ps_value(stmt[i + 1 : close], cwd)
                    if val is not None:
                        out.append("'" + val.replace("'", "''") + "'")
                        i = close + 1
                        changed = True
                        continue
            out.append(c)
            i += 1
        stmt = "".join(out)
        if not changed:
            break
    return stmt


def _outer_redirects(tokens: list[str], caret_escapes: bool) -> tuple[list[str], list[str]]:
    """Extract outer redirects after a wrapper switch; if `caret_escapes`, keep words with `^>` intact for cmd."""
    if not caret_escapes:
        return _extract_redirects(tokens)
    held = {f"RGE_HELD_{i}_": t for i, t in enumerate(tokens) if _cmd_escaped_redirect(t)}
    masked = [f"RGE_HELD_{i}_" if _cmd_escaped_redirect(t) else t for i, t in enumerate(tokens)]
    targets, rest = _extract_redirects(masked)
    return targets, [held.get(t, t) for t in rest]


def _cmd_escaped_redirect(tok: str) -> bool:
    """True if `tok` has `^>` or `^<` outside quotes (literal text in cmd; inside quotes it is already inert)."""
    q = ""
    for i, c in enumerate(tok):
        if q:
            if c == q:
                q = ""
        elif c in "\"'":
            q = c
        elif c == "^" and tok[i + 1:i + 2] in ("<", ">"):
            return True
    return False


def _strip_carets(text: str) -> str:
    """Strip cmd `^` escapes outside double quotes, quoting escaped operators so split/redirect leave them alone."""
    out, i, q = [], 0, False
    while i < len(text):
        c = text[i]
        if c == '"':
            q = not q
        elif c == "^" and not q and i + 1 < len(text):
            nxt = text[i + 1]
            out.append('"' + nxt + '"' if nxt in "&|<>()" else nxt)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


_CMD_IF = re.compile(
    r'(?is)^@?if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:"[^"]*"|\S+)|defined\s+\S+|errorlevel\s+\d+|cmdextversion\s+\d+'
    r'|(?:"[^"]*"|[^\s=]+)\s*==\s*(?:"[^"]*"|\S+)|(?:"[^"]*"|\S+)\s+(?:equ|neq|lss|leq|gtr|geq)\s+(?:"[^"]*"|\S+))'
    r'\s+(?P<rest>\S.*)$'
)


_ALT_CD: ContextVar[int] = ContextVar("rge_alt_cd", default=0)
_MAX_BLOCK_DEPTH = 8  # nested script blocks followed; deeper ones prompt
_ITEM_VERBS = {"get-item", "gi", "get-childitem", "gci", "ls", "dir"}
_ITEM_MUTATORS = re.compile(r"(?i)\.(delete|moveto|copyto|replace|create|createtext|createsubdirectory|appendtext|"
                            r"openwrite|open|encrypt|decrypt|setaccesscontrol|refresh)\s*\(")


def _item_method_queries(inner: str, rest: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    """`(Get-Item docs\\a.md).Delete()` deletes; other mutating FileInfo/DirectoryInfo methods write."""
    m = _ITEM_MUTATORS.search(rest)
    toks = _tokenize_statement(inner.strip())
    if not m or not toks or toks[0].lower() not in _ITEM_VERBS:
        return []
    named, pos = _parse_operands(toks)
    target = named.get("path") or named.get("literalpath") or (pos[0] if pos else ".")
    out: list[Query] = []
    for t in _split_list(target):
        t = _ps_literal(t) if t[:1] in "'\"" else t
        out.extend(_delete(t, cwd, config, bash) if m.group(1).lower() in ("delete", "moveto") else
                   _write(t, cwd, config, bash))
    return out


def _sure_step(stmt: str, cwd: str | None, config: PathConfig, bash: bool, ws: str, made: set[str]) -> bool:
    """True for an && step that does not fail in practice: cd/pushd into an existing or `mkdir -p`-created dir."""
    toks = _tokenize_statement(stmt.strip())
    if not toks:
        return False
    verb = toks[0].lower()
    if verb in CD_VERBS and len(toks) == 2:
        p = normalize_path(_prep_path(toks[1], cwd, config, bash), cwd, ws)
        if not p:
            return False
        if p.rstrip("/") in made:  # check in-memory set first; never probe a UNC path or remote drive
            return True
        from rge.agy.paths import _drive_is_remote

        if p.startswith("//") or (len(p) >= 2 and p[1] == ":" and _drive_is_remote(p[:2])):
            return False
        return os.path.isdir(p)
    if verb == "mkdir" and "-p" in toks[1:]:
        for t in toks[1:]:
            if not t.startswith("-"):
                p = normalize_path(_prep_path(t, cwd, config, bash), cwd, ws)
                if p:
                    parts = p.rstrip("/").split("/")
                    for k in range(1, len(parts) + 1):  # -p creates missing parents too
                        made.add("/".join(parts[:k]))
        return True
    return False


def _bash_opts(tokens: list[str]) -> list[str]:
    """bash/sh options before the first operand (the script), with the values of value-taking options skipped."""
    out: list[str] = []
    k = 1
    while k < len(tokens):
        t = tokens[k]
        if t in _BASH_VALUE_OPTS:
            out.append(t)
            k += 2
            continue
        if t.startswith(("-", "+")) and t not in ("-", "--"):
            out.append(t)
            k += 1
            continue
        break
    return out


def _brace_count(word: str) -> int:
    """How many words bash brace expansion makes of `word` (bounded)."""
    n = 1
    for m in re.finditer(r"(?<!\$)\{([^{}\s'\"]*,[^{}\s'\"]*)\}", word):
        n *= len(m.group(1).split(","))
        if n > 10_000:
            break
    return n


def _ps_group_inner(st: str, bare: bool = False) -> str | None:
    """The content of a PowerShell group followed by member access or an index (`(cmd).Prop`, `(cmd)[0]`,
    `(cmd).Method()`); with ``bare``, also a plain `(cmd)`. None otherwise."""
    if not st.startswith("("):
        return None
    close = _match_paren(st, 0, False)
    if close <= 1:
        return None
    rest = st[close + 1 :].strip()
    member = r"""(?:\.\w+(?:\((?:[^()'"$]|'[^']*'|"[^"$]*")*\))?|\[[^\]]*\])"""  # e.g. .Split(',')
    if (bare and not rest) or (rest and re.fullmatch(f"(?:{member})+", rest)):
        return st[1:close]
    return None


def _bash_braces(word: str, limit: int = 16) -> list[str]:
    """bash brace expansion of an unquoted word: `{docs,src}/a` -> docs/a, src/a (no nesting; capped)."""
    m = re.search(r"(?<!\$)\{([^{}\s'\"]*,[^{}\s'\"]*)\}", word)
    if not m or "'" in word[: m.start()] or '"' in word[: m.start()] or word.count("{") > 8:
        return [word]  # >8 groups are left as written (cost bound)
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(_bash_braces(word[: m.start()] + alt + word[m.end():], limit))
        if len(out) >= limit:
            break
    return out[:limit]


def _skip_ws(s: str, i: int) -> int:
    while i < len(s) and s[i].isspace():
        i += 1
    return i


def _match_paren_cmd(s: str, start: int) -> int:
    """Index of the `)` closing the `(` at start in cmd text (double and single quotes and backticks are opaque)."""
    depth, q = 0, None
    for i in range(start, len(s)):
        c = s[i]
        if q:
            if c == q:
                q = None
        elif c in "\"'`":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _parse_cmd_for(st: str) -> tuple[dict[str, str | None], str, str, str] | None:
    """Linear-time parser for cmd `for [/d] [/r [root]] [/l] [/f ["opts"]] %x in (set) do command`, or None."""
    m = re.match(r"(?is)for\s+", st)
    if not m:
        return None
    i = m.end()
    flags: dict[str, str | None] = {}
    flag_re = re.compile(r"/([a-zA-Z])(?=\s)")
    while True:
        fm = flag_re.match(st, i)
        if not fm:
            break
        letter = fm.group(1).lower()
        i = _skip_ws(st, fm.end())
        flags.setdefault(letter, None)
        if letter in ("r", "f") and st.startswith('"', i):
            j = st.find('"', i + 1)
            if j < 0:
                return None
            flags[letter] = st[i + 1 : j]
            i = _skip_ws(st, j + 1)
        elif letter == "r" and i < len(st) and st[i] not in "%/":
            vm = re.compile(r"\S+").match(st, i)
            if vm:
                flags[letter] = vm.group(0)
                i = _skip_ws(st, vm.end())
    vm = re.compile(r"%%?([A-Za-z])\s+in\s*\(", re.I).match(st, i)
    if not vm:
        return None
    var, open_i = vm.group(1), vm.end() - 1
    close = _match_paren_cmd(st, open_i)
    if close < 0:
        return None
    dm = re.compile(r"\s*do\s+", re.I).match(st, close + 1)
    if not dm:
        return None
    return flags, var, st[open_i + 1 : close], st[dm.end() :]


def _for_modify(item: str, mods: str) -> str:
    """cmd for-variable modifiers: d (drive), p (path), n (name), x (extension); other modifiers give the item."""
    if not mods or not any(c in mods for c in "dpnx"):
        return item
    import ntpath

    drive, rest = ntpath.splitdrive(item)
    head, tail = ntpath.split(rest)
    name, ext = ntpath.splitext(tail)
    parts = {"d": drive, "p": (head + "\\") if head else "", "n": name, "x": ext}
    return "".join(parts[c] for c in "dpnx" if c in mods)


def _zone_dirs(config: PathConfig) -> list[str]:
    """Top-level docs folders and protected folders of the workspace (for recursive and wildcard cmd loops)."""
    ws = config.workspace_roots[0] if config.workspace_roots else ""
    out = [f"{ws}/{d}" for d in config.docs_dir_names] + [f"{ws}/.agents", f"{ws}/.agent"] + [*config.hook_dirs, *config.claude_dirs]
    out += [f"{ws}/{n}" for n in config.protected_names]
    return [normalize_path(d, None, ws) for d in out if d]


def _start_process_param(flag: str) -> str:
    """Start-Process parameter for a (possibly abbreviated) flag: a name, "_switch" or "_value" (ambiguous or
    unknown names are taken to consume a value, so the rest of the command is still classified)."""
    params = {
        "filepath": True, "argumentlist": True, "workingdirectory": True, "redirectstandardoutput": True,
        "redirectstandarderror": True, "redirectstandardinput": True, "verb": True, "windowstyle": True,
        "credential": True, "environment": True, "wait": False, "passthru": False, "nonewwindow": False,
        "usenewenvironment": False, "loaduserprofile": False, "whatif": False, "confirm": False,
    }
    aliases = {"args": "argumentlist", "pspath": "filepath", "path": "filepath", "lup": "loaduserprofile",
               "nnw": "nonewwindow", "rso": "redirectstandardoutput", "rse": "redirectstandarderror",
               "rsi": "redirectstandardinput"}
    name = flag.lstrip("-").lower()
    if name in aliases:
        return aliases[name]
    if name in params:
        return name if params[name] else "_switch"
    cands = [p for p in params if p.startswith(name)]
    if len(cands) == 1:
        return cands[0] if params[cands[0]] else "_switch"
    if cands and not any(params[p] for p in cands):
        return "_switch"
    return "_value"


def _start_process_command(tokens: list[str]) -> tuple[str | None, str | None, list[str]]:
    """Return (command line, -WorkingDirectory, -RedirectStandardOutput/-Error targets) for Start-Process.

    Keeps wrapper commands (`-Command`, `/c`, `-c`) quoted so trailing items remain in the child shell.
    """
    fp: str | None = None
    items_tok: str | None = None
    wd: str | None = None
    redirs: list[str] = []
    pos: list[str] = []

    def take_array(first: list[str], k: int) -> tuple[str, int]:
        vals = list(first)
        while vals and k < len(tokens) and (vals[-1].endswith(",") or tokens[k].startswith(",")):
            vals.append(tokens[k])
            k += 1
        return " ".join(vals), k

    k = 1
    while k < len(tokens):
        t = tokens[k]
        if t.startswith("-") and len(t) > 1 and not t[1].isdigit():
            flag, colon, attached = t.partition(":")
            p = _start_process_param(flag)
            if p == "_switch":
                k += 1
                continue
            if colon:
                val, k = take_array([attached], k + 1)
            elif k + 1 < len(tokens):
                val, k = take_array([tokens[k + 1]], k + 2)
            else:
                val, k = "", k + 1
            if p == "filepath":
                fp = val
            elif p == "argumentlist":
                items_tok = val
            elif p == "workingdirectory":
                wd = val
            elif p in ("redirectstandardoutput", "redirectstandarderror") and val:
                redirs.append(val)
            continue
        val, k = take_array([t], k + 1)
        pos.append(val)
    if fp is None and pos:
        fp = pos.pop(0)
    if items_tok is None and pos:
        items_tok = pos.pop(0)
    if not fp:
        return None, None, redirs
    prog = _ps_literal(fp)
    prog_tok = f'"{prog}"' if any(ch.isspace() for ch in prog) else prog
    if items_tok:
        it_s = items_tok.strip()
        if it_s.startswith("@(") and it_s.endswith(")"):
            items_tok = it_s[2:-1]
        elif it_s.startswith("(") and _match_paren(it_s, 0, False) == len(it_s) - 1:
            items_tok = it_s[1:-1]
    items = [_ps_literal(x) for x in _split_list(items_tok)] if items_tok else []
    base = _exe_basename(prog_tok)
    wd_val = _ps_literal(wd) if wd else None
    if base in WRAPPER_VERBS:
        for idx, it in enumerate(items):
            low = it.lower()
            if low in WRAPPER_SWITCHES or (base in ("bash", "sh", "zsh", "dash") and re.match(r"^-[a-z]*c$", low)):
                inner = " ".join(items[idx + 1 :])
                return " ".join([prog_tok, *items[: idx + 1]]) + f' "{inner}"', wd_val, redirs
        return " ".join([prog_tok, *items]), wd_val, redirs
    # program run without a shell: shell operators in args are data (e.g. rg "->")
    args = ['"' + a.replace('"', '\\"') + '"' if re.search(r"[<>|&;]", a) else a for a in items]
    return " ".join([prog_tok, *args]), wd_val, redirs


def _ps_cwd(cwd: str | None, ws: str) -> str | None:
    """Effective cwd for `$PWD`/`(Get-Location)` using the same base rule as path classification."""
    from rge.agy.paths import _base_dir

    return _base_dir((cwd or "").strip() or None, ws)


def _run_child(
    text: str, cwd: str | None, config: PathConfig, depth: int, dialect: str, vars_ctx: dict[str, list[str]]
) -> list[Query]:
    """Classify the command of a child shell (`cmd /c`, `powershell -Command`, Start-Process) in its dialect."""
    if dialect == "bash":
        return _classify_shell(text, cwd, config, depth, True, vars_ctx=vars_ctx)
    tok = _DIALECT.set(dialect)
    try:
        return _classify_shell(text, cwd, config, depth, False, vars_ctx=vars_ctx)
    finally:
        _DIALECT.reset(tok)


def _cmd_for_queries(
    pf: tuple[dict[str, str | None], str, str, str],
    cwd: str | None,
    config: PathConfig,
    depth: int,
    bash: bool,
    known: dict[str, list[str]],
) -> list[Query]:
    """Classify cmd `for` loops (`/r`, `/d`, `/l`, `/f`, and literal item lists).

    When items are unknown or exceed `_MAX_LOOP_ITEMS`, item-dependent writes emit `script_uninspected`.
    """
    flags, var, items_text, body = pf
    out: list[Query] = []
    var_re = re.compile(r"%%?(?:~([fdpnxsatz]*?))?" + re.escape(var))
    budget = _LOOP_BUDGET.get()
    ws = config.workspace_roots[0] if config.workspace_roots else ""

    def copy() -> dict[str, list[str]]:
        return {k: list(v) for k, v in known.items()}

    def body_for(item: str) -> str:
        return var_re.sub(lambda m: _for_modify(item, m.group(1) or ""), body)

    def unknown_items(reason: str) -> None:
        qa = _classify_shell(body_for("rgeitemx"), cwd, config, depth + 1, bash, vars_ctx=copy())
        qb = _classify_shell(body_for("rgeitemy"), cwd, config, depth + 1, bash, vars_ctx=copy())
        out.extend(q for q in qa if q in qb)
        dependent = [q for q in qa if q not in qb]
        if any(q.action in ("write_file", "delete_file") for q in dependent):
            out.append(Query("script_uninspected", "ANY", f"cmd for loop: {reason}"))
        out.extend(q for q in dependent if q.action not in ("write_file", "delete_file"))

    t = items_text.strip()
    items: list[str]
    if "l" in flags:
        nums = re.findall(r"-?\d+", t)
        if len(nums) != 3 or any(len(x.lstrip("-")) > 12 for x in nums) or int(nums[1]) == 0:
            unknown_items("/l range not known")
            return out
        s, step, e = (int(x) for x in nums)
        rng = range(s, e + (1 if step > 0 else -1), step)
        items = [str(v) for v in itertools.islice(rng, _MAX_LOOP_ITEMS + 1)]
    elif "f" in flags:
        backq = "usebackq" in (flags.get("f") or "").lower()
        cmd_q, str_q = ("`", "'") if backq else ("'", '"')
        if len(t) >= 2 and t[0] == t[-1] == cmd_q:
            out.extend(_classify_shell(t[1:-1], cwd, config, depth + 1, bash, vars_ctx=copy()))  # command output runs
            unknown_items("for /f output not known")
            return out
        if len(t) >= 2 and t[0] == t[-1] == str_q:
            dm = re.search(r"delims=([^\s\"]*)", flags.get("f") or "", re.I)
            delims = re.escape(dm.group(1)) if dm else ""
            items = [x for x in re.split(r"[\s,;" + delims + r"]+", t[1:-1]) if x]
        else:
            unknown_items("for /f file contents not known")
            return out
    else:
        items = [_unquote(x) for x in re.findall(r'"[^"]*"|[^\s,;=]+', t)]  # `=` separates items too
        if "r" in flags:
            root = _unquote(flags.get("r") or ".")
            base = normalize_path(root, cwd, ws)
            dirs = [root] + [z for z in _zone_dirs(config) if base and (z == base or z.startswith(base.rstrip("/") + "/"))]
            items = [d.rstrip("\\/") + "\\" + it for d in dirs for it in items]
        elif "d" in flags:
            import fnmatch

            extra: list[str] = []
            for it in items:
                if any(ch in it for ch in "*?"):
                    head, _, pat = it.replace("/", "\\").rpartition("\\")
                    hdir = normalize_path(head or ".", cwd, ws).rstrip("/")
                    for z in _zone_dirs(config):
                        zh, _, zn = z.rpartition("/")
                        if hdir and zh == hdir and fnmatch.fnmatch(zn.lower(), pat.lower()):
                            extra.append(z)
            items = items + extra
    truncated = len(items) > _MAX_LOOP_ITEMS
    if truncated and "l" in flags:
        items = items[: _MAX_LOOP_ITEMS - 1] + items[-1:]  # numbers: the first and last show every shape
        truncated = False
    for it in items[:_MAX_LOOP_ITEMS]:
        if budget is not None:
            if budget[0] <= 0:
                truncated = True
                break
            budget[0] -= 1
        child = copy()
        out.extend(_classify_shell(body_for(it), cwd, config, depth + 1, bash, vars_ctx=child))
        _merge_vars(known, child)  # `for ... do set d=%f` sets d for later statements
    if truncated:
        unknown_items("too many items")
    return out


def _classify_shell(
    cmd: str,
    cwd: str | None,
    config: PathConfig,
    depth: int = 0,
    bash: bool = False,
    upstream: str | None = None,
    vars_ctx: dict[str, list[str]] | None = None,
) -> list[Query]:
    own = _LOOP_BUDGET.set([_LOOP_BUDGET_TOTAL]) if _LOOP_BUDGET.get() is None else None
    own_made = _MADE_DIRS.set(set()) if _MADE_DIRS.get() is None else None
    own_glob = _GLOB_LEFT.set([_GLOB_BUDGET]) if _GLOB_LEFT.get() is None else None
    pending = _PENDING_CONTENT.set(None)
    # Set dialect to "bash" before splitting so backslash escapes and grouping match bash rules.
    dtok = _DIALECT.set("bash") if bash else None
    try:
        text, sure = _drop_comments(cmd, _dialect(bash))
        if sure or text == cmd:
            return _classify_shell_body(text, cwd, config, depth, bash, upstream, vars_ctx)
        # Where comments are uncertain, classify both stripped and raw text.
        both = {k: list(v) for k, v in vars_ctx.items()} if vars_ctx is not None else None
        found = _classify_shell_body(text, cwd, config, depth, bash, upstream, both)
        return found + _classify_shell_body(cmd, cwd, config, depth, bash, upstream, vars_ctx)
    finally:
        if dtok is not None:
            _DIALECT.reset(dtok)
        _PENDING_CONTENT.reset(pending)
        if own is not None:
            _LOOP_BUDGET.reset(own)
        if own_made is not None:
            _MADE_DIRS.reset(own_made)
        if own_glob is not None:
            _GLOB_LEFT.reset(own_glob)


def _classify_shell_body(
    cmd: str,
    cwd: str | None,
    config: PathConfig,
    depth: int,
    bash: bool,
    upstream: str | None,
    vars_ctx: dict[str, list[str]] | None,
) -> list[Query]:
    queries: list[Query] = []
    dialect = _dialect(bash)
    # `$(...)`, `@(...)`, and backticks run before their statement in that statement's cwd (after any `cd`).
    subs = [(p, t) for p, t in _subexpressions_at(cmd, bash) if not _value_only(t)] if dialect != "cmd" else []
    if depth >= 3 and any(_runs_command(t) for _, t in subs):
        # Nesting deeper than the classifier follows is never a silent allow.
        queries.append(Query("script_uninspected", "ANY", "command nested too deep"))
        subs = []
    orig_cwd = cwd
    first_ws = config.workspace_roots[0] if config.workspace_roots else ""
    pipe_target: str | None = upstream
    pipe_extra: list[str] = []  # extra docs/protected/instruction items of a listed pipeline input
    pipe_literal: str | None = None  # quoted literal text sent down the pipeline
    pipe_all: list[str] = []  # all listed items, for copy/rename consuming the pipeline
    pipe_here: str | None = None
    pipe_sources: list[str] = []  # files whose content an earlier stage sends (`Get-Content x.py | python -`)
    pipe_unknown = False  # earlier stage sends unfollowable text (`echo "$x"`)
    pipe_overflow = False  # listed items exceeded cap; consumers that write ask
    cursor = 0
    known_vars: dict[str, list[str]] = vars_ctx if vars_ctx is not None else {}
    # cmd expands %x% when reading the line and !x! when executing.
    cmd_snapshot = {k: list(v) for k, v in known_vars.items()} if dialect == "cmd" else None

    def copy_vars() -> dict[str, list[str]]:
        return {k: list(v) for k, v in known_vars.items()}

    def nested(text: str, d: int, up: str | None = None) -> list[Query]:
        """Same process (block, subshell, $(...), grouping): values flow in, and back out as alternatives."""
        child = copy_vars()
        res = _classify_shell(text, cwd, config, d, bash, upstream=up, vars_ctx=child)
        _merge_vars(known_vars, child)
        return res

    seps: list[str] = []
    bash_block = 0
    chain_sure = True
    chain_cd_ok = True
    made_dirs: set[str] = _MADE_DIRS.get() if _MADE_DIRS.get() is not None else set()  # dirs `mkdir -p` made earlier
    stmts = _split_statements(cmd, seps)
    stmt_cwd_restore: str | None = None
    for si, (stmt, piped) in enumerate(stmts):
        if stmt_cwd_restore is not None:  # `env -C dir cmd` changed cwd for one statement only
            cwd, stmt_cwd_restore = stmt_cwd_restore, None
        stmt_orig = stmt
        creators = _HEREDOC_CREATORS.get()
        sep_before = seps[si] if si < len(seps) else ""
        sep_after = seps[si + 1] if si + 1 < len(seps) else ""
        # Conditional assignments only add alternatives rather than replacing.
        conditional = sep_before in ("&&", "||", "|") or sep_after == "|"
        # A heredoc creator counts only when it surely runs (not after || or a fallible &&).
        chain_before = True if sep_before in ("", ";") else (chain_sure if sep_before == "&&" else False)
        cd_ok_before = True if sep_before in ("", ";") else (chain_cd_ok if sep_before == "&&" else False)
        after_and = sep_before == "&&" and not sep_after == "|"
        sure_creator = not conditional or (after_and and chain_before)
        # After a fallible && step, a creator counts only if the target file does not yet exist (same cwd either way).
        absent_creator = not sure_creator and after_and and cd_ok_before
        _PENDING_CONTENT.set(creators.get(stmt.strip()) if creators and depth == 0 and (sure_creator or absent_creator)
                             else None)
        _PENDING_ABSENT.set(absent_creator)
        step_sure = _sure_step(stmt, cwd, config, bash, first_ws, made_dirs)
        chain_sure = chain_before and step_sure
        chain_cd_ok = cd_ok_before and (step_sure or not re.match(r"(?i)\s*(?:cd|chdir|pushd|push-location|set-location|sl)\b", stmt))
        pos = cmd.find(stmt, cursor)
        stmt_end = pos + len(stmt) if pos >= 0 else cursor + len(stmt)
        cursor = stmt_end if pos >= 0 else cursor
        while subs and subs[0][0] < stmt_end:
            queries.extend(nested(subs.pop(0)[1], depth + 1))
        if not piped:
            pipe_target, pipe_here = upstream if depth and upstream else None, None
            pipe_extra = []
            pipe_literal = None
            pipe_all = []
            pipe_sources = []
            pipe_unknown = False
            pipe_overflow = False
        # Grouped statement `(cmd)` runs in the same shell layer (keep depth); bash `((...))` is arithmetic.
        st_strip = stmt.strip()
        if dialect == "ps" and sep_after == "|" and st_strip.startswith(("(", "@(")):
            g_txt = st_strip[1:] if st_strip.startswith("@") else st_strip
            if _match_paren(g_txt, 0, False) == len(g_txt) - 1:
                g_vals = [_ps_value(x, _ps_cwd(cwd, first_ws)) for x in _split_list(g_txt[1:-1])]
                if g_vals and all(v is not None for v in g_vals):
                    zf = _zone_items(g_vals, cwd, config, bash)
                    pipe_target = (zf or g_vals)[0]
                    pipe_extra = [v for v in zf if v != pipe_target][:_MAX_PIPE_EXTRA]
                    pipe_all = [v for v in g_vals if v][:_MAX_PIPE_EXTRA + 1]
                    pipe_literal = "\n".join(g_vals)  # `('a','b') | powershell -` runs each line
                    pipe_here, pipe_sources, pipe_unknown = None, [], False
                    if len(zf) > _MAX_PIPE_EXTRA + 1 or len(g_vals) > _MAX_PIPE_EXTRA + 1:
                        pipe_overflow = True  # a consumer that writes asks
                    continue
        if st_strip.startswith("(") and not (bash and st_strip.startswith("((")) and \
                _match_paren(st_strip, 0, bash) == len(st_strip) - 1 and len(st_strip) > 2:
            queries.extend(nested(st_strip[1:-1], depth))
            continue
        if bash and re.match(r"^\{\s", st_strip) and re.search(r"(?:^|[;\s])\}$", st_strip):
            queries.extend(nested(st_strip[1:-1].strip(), depth))  # `{ cmd; }` runs cmd
            continue
        inner_g = _ps_group_inner(st_strip) if dialect == "ps" else None
        if inner_g is not None:  # `(Get-Content x).Length`, `(...)[0]`, `(...).Trim()`
            queries.extend(nested(inner_g, depth))
            queries.extend(_item_method_queries(inner_g, st_strip[_match_paren(st_strip, 0, False) + 1 :], cwd,
                                                config, bash))
            continue

        if dialect == "bash" and _spaced_bang_redirect(st_strip):
            # `cmd >! word` passes `word` as an argument in bash but not zsh; prompt on the ambiguity.
            queries.append(Query("script_uninspected", "ANY", "`>! word` means different things in bash and zsh"))
        if dialect == "bash" and (zf := _ZSH_SHORT_FOR.match(st_strip)):
            # zsh short loop `for d (a b) cmd`
            queries.extend(nested(f"for {zf.group(1)} in {zf.group(2)}; do {zf.group(3)}; done", depth))
            continue
        if dialect == "bash":
            # Strip control keywords (`do`, `then`, `if`, `while`, ...) and mark blocks conditional.
            block_before = bash_block
            while True:
                km = re.match(r"(?s)^(do|then|else|elif|if|while|until|!|time(?=\s+[^-\s]))\s+(\S.*)$", st_strip)
                if not km:
                    break
                if km.group(1) in ("if", "while", "until"):
                    bash_block += 1
                stmt = st_strip = km.group(2).strip()
                kw_group = re.match(r"\((?!\()|\{\s", st_strip)
                if kw_group:
                    break
            if km is not None and re.match(r"\((?!\()|\{\s", st_strip):
                # `time (cmd)`, `! { cmd; }`: the group after a keyword runs
                queries.extend(nested(st_strip, depth))
                continue
            end_m = re.match(r"(?s)^(done|fi|esac)\b(.*)$", st_strip)
            if end_m:
                bash_block = max(0, bash_block - 1)
                stmt = st_strip = (": " + end_m.group(2).strip()) if end_m.group(2).strip() else ""
                if not st_strip:
                    continue  # `done < file` keeps only its redirections
            if st_strip in ("do", "then", "else", "{", "}"):
                continue
            if zc := _ZSH_SHORT_COND.match(st_strip):
                # zsh short `if [[ c ]] cmd` / `while (( c )) { cmd }` has no `fi`/`done`, so close block here.
                bash_block = block_before
                queries.extend(nested(zc.group(2), depth))
                continue
            if bash_block > 0:
                conditional = True
                _PENDING_CONTENT.set(None)  # inside if/while/for/case the creator may not run
            if st_strip.startswith("[["):  # `>` inside [[ ]] compares strings
                close_b = st_strip.find("]]")
                rest_b = st_strip[close_b + 2 :].strip() if close_b > 0 else ""
                if not rest_b or rest_b.startswith(("&&", "||")):
                    continue
                stmt = st_strip = ": " + rest_b
            fm_b = re.match(r"(?s)^for\s+([A-Za-z_]\w*)\s+in\s+(.+)$", st_strip)
            if fm_b:  # `for s in a b c`: s takes each listed value
                bash_block += 1
                loop_vals: list[str] = []
                ok_vals = True
                for w in _tokenize_statement(fm_b.group(2)):
                    for c in _expand_candidates(w, known_vars, "bash", assign=True):
                        if _brace_count(c) > 64:
                            ok_vals = False  # not listed in full -> unknown values
                        for b in _bash_braces(c, 64):
                            v = _bash_word_value(b)
                            if v is None:
                                ok_vals = False
                                continue
                            loop_vals.append(v)
                            unq = re.sub(r"'[^']*'|\"[^\"]*\"", "", b)
                            if re.search(r"[*?\[]", unq):  # `for d in d*` can match docs
                                head, sep_g, tail = v.partition("/")
                                loop_vals.extend(k + sep_g + tail for k in _zone_keys(config)
                                                 if fnmatch.fnmatchcase(k, head.lower()))
                if loop_vals and ok_vals:
                    _set_values(known_vars, fm_b.group(1), loop_vals, replace=True, cap=_MAX_LOOP_VALUES)
                else:
                    known_vars.pop(fm_b.group(1), None)
                continue

        if dialect == "cmd":
            im = _CMD_IF.match(st_strip)
            if im:  # `if cond command [else command]` runs a command
                rest_c = re.sub(r"(?i)\)\s*else\s*\(", ") & (", im.group("rest"))
                queries.extend(nested(rest_c, depth))
                continue

        if dialect == "cmd" and st_strip.startswith("@"):
            stmt = st_strip = st_strip.lstrip("@").strip()  # `@cmd` only turns off its echo
            if not st_strip:
                continue

        pre = _precommand_rewrite(stmt, dialect)
        if pre is not None:
            for tg, wd in pre.writes:
                w_dir = normalize_path(_prep_path(wd, cwd, config, bash), cwd, first_ws) or cwd if wd else cwd
                queries.extend(_write(tg, w_dir, config, bash))
            if pre.chdir and not (pre.opaque or pre.lookup):
                # Statement redirects are opened by the calling shell in its own folder before chdir.
                r_targets, r_rest = _extract_redirects(_tokenize_statement(pre.text))
                for tg in r_targets:
                    queries.extend(_write(tg, cwd, config, bash))
                pre.text = " ".join(r_rest)
                stmt_cwd_restore = cwd if stmt_cwd_restore is None else stmt_cwd_restore
                cwd = normalize_path(_prep_path(pre.chdir, cwd, config, bash), cwd, first_ws) or cwd
            if pre.opaque:
                queries.append(Query("script_uninspected", "ANY", pre.opaque))
            if pre.opaque or pre.lookup:
                for tg in _extract_redirects(_tokenize_statement(stmt))[0]:
                    queries.extend(_write(tg, cwd, config, bash))
                continue
            stmt = st_strip = pre.text
            if not stmt:
                continue
            if pre.xargs:
                # Map ANY targets to `xargs-input` so zone rules on docs/protected paths do not misfire on unknown args;
                # non-readonly commands also emit write_file/script_uninspected.
                for q in nested(stmt, depth):
                    if q.action in ("write_file", "delete_file") and q.resource == "ANY":
                        q = Query(q.action, "xargs-input", "arguments from xargs' input")
                    queries.append(q)
                first = [w for w, _, _ in _shell_words(stmt) if not re.match(r"^[A-Za-z_]\w*=", _unquote(w))]
                if not first or _exe_basename(_unquote(first[0])) not in _ONLY_READS:
                    queries.append(Query("write_file", "xargs-input", "arguments from xargs' input"))
                    queries.append(Query("script_uninspected", "ANY",
                                         "xargs runs a command with arguments RGE cannot see"))
                continue
            if stmt.startswith(("(", "{")):  # `time (cmd)`, `repeat 3 { cmd }`: the group runs
                queries.extend(nested(stmt, depth))
                continue

        # Track literal variable assignments so later statements see their possible values.
        expanded = assigned = False
        if dialect == "ps":
            for lv in re.findall(r"(?i)\bforeach\s*\(\s*\$(\w+)\s+in\b", stmt):
                known_vars.pop(_var_key(lv, "ps"), None)  # loop binds var to each item
            am = _PS_ASSIGN.match(stmt)
            if am:
                key = _var_key(am.group("b") or am.group("n"), "ps")
                pcwd = _ps_cwd(cwd, first_ws)
                cands = [_fold_concat(c, pcwd) for c in _expand_candidates(am.group("v"), known_vars, "ps", assign=True)]
                vals = [_ps_value(c, pcwd) for c in cands]
                if all(v is not None for v in vals):
                    for c in cands:  # flag $HOME protected mentions here since not all uses of $p can be followed
                        if re.match(r"(?i)\"?\$(?:home\b|\{home\})", c):
                            queries.extend(_scan_mentions(["", *_tokenize_statement(c)], c, cwd, config, bash))
                    lit = [v for v in vals if v is not None]
                    if am.group("op") == "+=":
                        base = known_vars.get(key)
                        if base is None:
                            if not conditional:
                                known_vars.pop(key, None)
                            continue
                        lit = [b + v for b in base for v in lit]
                    _set_values(known_vars, key, lit, replace=not conditional)
                    continue
                if not conditional:
                    known_vars.pop(key, None)
                stmt = cands[0]  # `$x = Remove-Item ...` still runs its command
                for alt in cands[1:]:
                    queries.extend(_classify_shell(alt, cwd, config, depth, bash, vars_ctx={}))
                    if _ONE_TEXT.fullmatch(alt.strip()):
                        queries.extend(_scan_mentions(["", alt], alt, cwd, config, bash))
                expanded = assigned = True
                st_strip = stmt.strip()
                if not st_strip:
                    continue
                inner_g = _ps_group_inner(st_strip, bare=True)
                if inner_g is not None:  # `$n = (Get-Content x).Count`
                    queries.extend(nested(inner_g, depth))
                    continue
        elif dialect == "cmd":
            set_toks = _tokenize_statement(stmt)
            if set_toks and set_toks[0].lower() == "set":
                rt, rest = _extract_redirects(set_toks)
                if rt:  # `set x=y>docs\a.md` still redirects
                    for tg in rt:
                        for c in _expand_candidates(tg, known_vars, "cmd", cmd_snapshot):
                            queries.extend(_write(c, cwd, config, bash))
                    stmt = " ".join(rest)
            cm = _CMD_SET.match(stmt) if re.match(r"(?i)\s*set\s", stmt) else None
            if cm:
                key = cm.group("n").lower()
                v = cm.group("v")
                if cm.group("q"):
                    v = v[: v.rfind('"')] if '"' in v else v
                v = v.replace('"', "")  # cmd drops quotes from path arguments
                sw = (cm.group("sw") or "").strip().lower()
                if sw == "/p" or (sw == "/a" and not re.fullmatch(r"\s*-?\d+\s*", v)):
                    if not conditional:
                        known_vars.pop(key, None)  # /a computes, /p asks
                    continue
                _set_values(known_vars, key, [x.strip() if sw == "/a" else x for x in
                                              _expand_candidates(v, known_vars, "cmd", cmd_snapshot)],
                            replace=not conditional)
                continue
        else:
            words = _tokenize_statement(stmt)
            rt, words = _extract_redirects(words)
            if words and words[0] == "unset":
                for tg in rt:
                    for c in _expand_candidates(tg, known_vars, "bash"):
                        queries.extend(_write(c, cwd, config, bash))
                for w in words[1:]:
                    if not w.startswith("-") and not conditional:
                        known_vars.pop(w, None)
                continue
            decl = bool(words) and words[0] in _BASH_DECL
            body_w = [w for w in words[1:] if not re.fullmatch(r"[-+][A-Za-z]+", w)] if decl else words
            npre = 0
            while not decl and npre < len(words) and _BASH_ASSIGN.match(words[npre]):
                npre += 1
            if 0 < npre < len(words):
                # `a=do b=cs cmd`: expose values to the command and child shells, and keep as alternatives.
                for w in words[:npre]:
                    name, _plus, raw = _BASH_ASSIGN.match(w).groups()
                    pvals = [_bash_path_value(c, _ps_cwd(cwd, first_ws), config)
                             for c in _expand_candidates(raw, known_vars, "bash", assign=True)]
                    _set_values(known_vars, name, [v for v in pvals if v is not None], replace=False)
                for tg in rt:  # `> docs/a.md FOO=1 cmd` still redirects
                    for c in _expand_candidates(tg, known_vars, "bash"):
                        queries.extend(_write(c, cwd, config, bash))
                stmt = " ".join(words[npre:])
                words = []
            if (decl and not body_w) or (body_w and all(
                    _BASH_ASSIGN.match(w) or (decl and re.fullmatch(r"[A-Za-z_]\w*", w)) for w in body_w)):
                for tg in rt:  # `x=y>docs/a.md` still redirects
                    for c in _expand_candidates(tg, known_vars, "bash"):
                        queries.extend(_write(c, cwd, config, bash))
                for w in body_w:
                    bm = _BASH_ASSIGN.match(w)
                    if not bm:
                        continue
                    name, plus, raw = bm.groups()
                    lit: list[str] = []
                    for c in _expand_candidates(raw, known_vars, "bash", assign=True):
                        val = _bash_path_value(c, _ps_cwd(cwd, first_ws), config)
                        if val is None:
                            lit = []
                            break
                        lit.append(val)
                    if not lit:
                        if not conditional:
                            known_vars.pop(name, None)
                        continue
                    if plus and name in known_vars:
                        lit = [b + v for b in known_vars[name] for v in lit]
                    _set_values(known_vars, name, lit, replace=not conditional)
                continue
        if not expanded and (known_vars or cmd_snapshot):
            cands = _expand_candidates(stmt, known_vars, dialect, cmd_snapshot)
            if getattr(cands, "truncated", False):
                queries.append(Query("script_uninspected", "ANY", "too many possible variable values"))
            stmt = cands[0]
            for alt in cands[1:]:
                queries.extend(_classify_shell(alt, cwd, config, depth, bash, upstream=pipe_target if piped else None,
                                               vars_ctx={}))
        if dialect == "ps":
            stmt = _fold_concat(stmt, _ps_cwd(cwd, first_ws))
        elif dialect == "bash" and re.search(r"(?<!\$)\{[^{}\s'\"]*,[^{}\s'\"]*\}", stmt):
            b_toks = _tokenize_statement(stmt)
            if any(_brace_count(t) > 64 for t in b_toks):
                queries.append(Query("script_uninspected", "ANY", "too many brace expansions"))
            stmt = " ".join(b for tok in b_toks for b in _bash_braces(tok, 64))
        if dialect == "ps" and sep_after == "|":  # literal sent down the pipeline binds $_
            lit_vals = [_ps_value(x, _ps_cwd(cwd, first_ws)) for x in _split_list(stmt.strip())]
            if lit_vals and all(v is not None for v in lit_vals):
                zone_first = _zone_items(lit_vals, cwd, config, bash)
                pipe_target = (zone_first or lit_vals)[0]
                pipe_extra = [v for v in zone_first if v != pipe_target][:_MAX_PIPE_EXTRA]
                pipe_literal = "\n".join(lit_vals)  # each listed string is a line of input
                pipe_here, pipe_sources, pipe_unknown = None, [], False
                pipe_all = [v for v in lit_vals if v][:_MAX_PIPE_EXTRA + 1]
                if len(zone_first) > _MAX_PIPE_EXTRA + 1 or len(lit_vals) > _MAX_PIPE_EXTRA + 1:
                    pipe_overflow = True  # a consumer that writes asks
                continue
        st_strip = stmt.strip()

        # cmd `for [/d|/r root|/l|/f] %x in (set) do command` runs the command once per item
        pf = _parse_cmd_for(st_strip) if not bash else None
        if pf:
            if depth >= 3:
                queries.append(Query("script_uninspected", "ANY", "command nested too deep"))
                continue
            queries.extend(_cmd_for_queries(pf, cwd, config, depth, bash, known_vars))
            continue

        tokens = _tokenize_statement(stmt)
        if not tokens:
            continue

        if dialect == "ps" and len(tokens) == 1 and not assigned and _ONE_TEXT.fullmatch(tokens[0]):
            continue  # standalone string is only printed (unfollowed assignment strings still get scanned)
        if dialect == "ps" and tokens[0].startswith(".{"):
            tokens = [".", tokens[0][1:], *tokens[1:]]
        call_op = tokens[0].startswith("&") or (dialect == "ps" and tokens[0] == "." and len(tokens) > 1)
        if tokens[0] == "&" or (call_op and tokens[0] == "."):  # `. .\x.ps1` runs the script in the same session
            tokens = tokens[1:]
        elif tokens[0].startswith("&") and len(tokens[0]) > 1:
            tokens = [tokens[0][1:], *tokens[1:]]
        if not tokens:
            continue

        if call_op and dialect == "ps" and tokens[0].startswith("{"):  # `& { ... }`
            if depth < _MAX_BLOCK_DEPTH:
                for block in _brace_blocks(stmt):
                    queries.extend(nested(block, depth + 1, pipe_target if piped else None))
            else:
                queries.append(Query("script_uninspected", "ANY", "blocks nested too deep"))
            rest = stmt
            for block in [] if re.search(r"(?i)\b(?:cd|sl|chdir|pushd|(?:set|push)-location)\b", stmt) else _brace_blocks(stmt):  # the folder stays after the block
                rest = rest.replace("{" + block + "}", " ", 1)
            queries.extend(_scan_words(_tokenize_statement(rest), rest, cwd, config, bash))  # its arguments and a redirect
            continue

        if tokens[0].startswith(("@'", '@"')):
            pipe_here = _here_body(tokens[0])  # a literal; its consumer decides what it means
            pipe_literal, pipe_sources, pipe_unknown = None, [], False
            continue

        verb = _exe_basename(tokens[0])
        if piped and sep_after == "|" and verb not in _PIPE_KEEPS and (
                pipe_literal is not None or pipe_here is not None or pipe_sources):
            # `echo ok | python gen.py | sh` runs python's output, not `ok`
            pipe_literal, pipe_here, pipe_sources, pipe_unknown = None, None, [], True
        w_cwd = cwd
        if verb in _RUNNERS:  # `uv run powershell -Command x` is the wrapped shell
            r_toks = _strip_runner(tokens)
            if r_toks is not tokens and r_toks and _exe_basename(r_toks[0]) in WRAPPER_VERBS:
                r_dir = _runner_directory(tokens[: len(tokens) - len(r_toks)])
                if r_dir:
                    w_cwd = normalize_path(_prep_path(r_dir, cwd, config, bash), cwd, first_ws) or cwd
                tokens, verb = r_toks, _exe_basename(r_toks[0])

        wrapper_idx: int | None = None
        if depth < 2 and verb in WRAPPER_VERBS:
            skip_next = False
            for idx in range(1, len(tokens)):
                low_sw = tokens[idx].lower()
                if skip_next:
                    skip_next = False
                    continue
                # `bash x.sh -c` / `powershell -File x.ps1 -c`: the -c belongs to the script
                if low_sw in _PS_FILE_SWITCHES and verb not in ("bash", "sh", "zsh", "dash", "cmd"):
                    break
                if verb in ("bash", "sh", "zsh", "dash"):
                    if tokens[idx] in _BASH_VALUE_OPTS:
                        skip_next = True
                        continue
                    if not tokens[idx].startswith(("-", "+")):
                        break
                if verb == "cmd" and not tokens[idx].startswith("/"):
                    break
                # bash/sh combined short flags ending in c (`-lc`, `-ec`, `-xec`) also take the command string
                if low_sw in WRAPPER_SWITCHES or (
                    verb in ("bash", "sh", "zsh", "dash") and re.match(r"^-[a-z]*c$", low_sw)
                ):
                    wrapper_idx = idx
                    break
        elif verb in WRAPPER_VERBS and any(
            t.lower() in WRAPPER_SWITCHES or (verb in ("bash", "sh", "zsh", "dash") and re.match(r"^-[a-z]*c$", t.lower()))
            for t in tokens[1:]
        ):
            queries.append(Query("script_uninspected", "ANY", "command nested too deep"))
            for tg in _extract_redirects(tokens)[0]:  # outer redirect still writes
                queries.extend(_write(tg, cwd, config, bash))
            continue

        if verb in ("powershell", "pwsh") and any(re.match(
                r"(?i)[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?:\S", t) for t in tokens[1:]):
            queries.append(Query("script_uninspected", "ANY", "powershell -Command:<text> is not read"))
        if _is_opaque_statement(verb, tokens, stmt, wrapper_idx):
            queries.append(Query("run_command_opaque", "ANY", "opaque"))
            iex_lit = tokens[1] if len(tokens) == 2 else (
                tokens[2] if len(tokens) == 3 and tokens[1].lower() in ("-command", "-c") else None)
            if verb in ("iex", "invoke-expression") and iex_lit is not None and depth < 2:
                literal = iex_lit
                if len(literal) >= 2 and literal[0] == literal[-1] and literal[0] in ('"', "'"):
                    queries.extend(nested(literal[1:-1], depth + 1))

        child_dialect = "bash" if verb in ("bash", "sh", "zsh", "dash") else ("cmd" if verb == "cmd" else "ps")
        if piped and verb in WRAPPER_VERBS and (wrapper_idx is None or (
                len(tokens) >= wrapper_idx + 2 and tokens[wrapper_idx + 1].strip("'\"") == "-")) and (
                (wrapper_idx is not None) or _shell_reads_stdin(verb, tokens)) and pipe_literal is None and \
                pipe_here is None and not pipe_sources and not pipe_unknown:
            # `curl ... | sh`, `python gen.py | bash`, `iwr ... | powershell -`: shell runs another program's output
            queries.append(Query("run_command_opaque", "ANY", "a shell runs the output of another program"))
            for tg in _extract_redirects(tokens)[0]:
                queries.extend(_write(tg, cwd, config, bash))
            continue
        stdin_cmd = wrapper_idx is not None and len(tokens) >= wrapper_idx + 2 and \
            tokens[wrapper_idx + 1].strip("'\"") == "-"
        if piped and verb in WRAPPER_VERBS and (wrapper_idx is None or stdin_cmd) and depth >= 2 and (
                pipe_literal or pipe_here or pipe_sources or pipe_unknown) and (
                stdin_cmd or _shell_reads_stdin(verb, tokens)):
            queries.append(Query("script_uninspected", "ANY", "command nested too deep"))
            for tg in _extract_redirects(tokens)[0]:  # outer redirect still writes
                queries.extend(_write(tg, cwd, config, bash))
            continue
        if piped and verb in WRAPPER_VERBS and (wrapper_idx is None or stdin_cmd) and depth < 2:
            # Only a shell with no script argument runs stdin (`'x' | powershell -File s.ps1` runs s.ps1).
            bare_stdin = stdin_cmd or _shell_reads_stdin(verb, tokens)
            outer = [w for t in _extract_redirects(tokens)[0] for w in _write(t, cwd, config, bash)]
            if pipe_here is not None and bare_stdin:  # `@'x'@ | powershell -` runs the here-string
                queries.extend(_run_child(pipe_here, cwd, config, depth + 1, child_dialect,
                                          _child_env(known_vars, dialect, child_dialect)))
                queries.extend(outer)
                continue
            if pipe_literal is not None and bare_stdin and pipe_unknown:
                queries.append(Query("script_uninspected", "ANY", "text sent to a shell that RGE cannot follow"))
            if pipe_literal is not None and bare_stdin:  # `'cmd' | powershell -Command -` runs the text
                queries.extend(_run_child(pipe_literal, cwd, config, depth + 1, child_dialect,
                                          _child_env(known_vars, dialect, child_dialect)))
                queries.extend(outer)
                continue
            if pipe_unknown and bare_stdin:
                queries.append(Query("script_uninspected", "ANY", "text sent to a shell that RGE cannot follow"))
                queries.extend(outer)
                continue
            if pipe_sources and bare_stdin:  # `Get-Content x.ps1 | powershell -Command -`: the file's text runs
                queries.append(Query("script_uninspected", "ANY", "a file sent to a shell's input"))
                queries.extend(outer)
                continue

        if wrapper_idx is not None:
            switch_match = tokens[wrapper_idx]
            m = re.search(r"(?i)(?:^|\s)" + re.escape(switch_match) + r"\s+(.*)$", stmt, re.DOTALL)
            if m:
                inner = m.group(1).strip()
                if verb in ("bash", "sh", "zsh", "dash") and wrapper_idx + 1 < len(tokens):
                    # `bash -c 'cmd' name args`: the command is the next word; trailing args are $0..
                    inner = tokens[wrapper_idx + 1].strip()
                    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in "'\"":
                        inner = inner[1:-1]  # one pair of outer quotes (the content keeps its own quotes)
                    if wrapper_idx + 2 < len(tokens) and re.search(r"\$(?:\{?[0-9@*#]|@|\{?argv\b)", inner):
                        queries.append(Query("script_uninspected", "ANY", "bash -c with positional arguments"))
                    for tg in _extract_redirects(tokens)[0]:
                        queries.extend(_write(tg, cwd, config, bash))
                elif (r_split := _outer_redirects(tokens[wrapper_idx + 1:], verb == "cmd" and not bash))[0] \
                        and r_split[1]:
                    # Unquoted redirects after the switch belong to the outer shell (except cmd `^>` under PS/cmd,
                    # which stays the child's text; bash has no caret escape so `>` is a redirect there).
                    rest_toks = r_split[1]
                    if len(rest_toks) == 1 and len(rest_toks[0]) >= 2 and rest_toks[0][0] == rest_toks[0][-1] and \
                            rest_toks[0][0] in "'\"":
                        inner = rest_toks[0][1:-1].strip()
                    else:
                        inner = " ".join(rest_toks)
                    for tg in r_split[0]:
                        queries.extend(_write(tg, cwd, config, bash))
                elif (inner.startswith('"') and inner.endswith('"')) or (inner.startswith("'") and inner.endswith("'")):
                    inner = inner[1:-1].strip()
                if verb == "cmd":
                    inner = _strip_carets(inner)  # `cmd /c del do^cs\a.md`
                if verb not in ("bash", "sh", "zsh", "dash"):  # e.g. `powershell > f -Command x`
                    for tg in _extract_redirects(tokens[1:wrapper_idx])[0]:
                        queries.extend(_write(tg, cwd, config, bash))
                # a new process inherits environment variables only (`$env:X -> %X%`)
                if child_dialect == "bash" and re.match(r"\s*(?:\$\(|`)", inner):
                    queries.append(Query("run_command_opaque", "ANY", "a shell runs the output of another program"))
                queries.extend(_run_child(inner, w_cwd, config, depth + 1, child_dialect,
                                          _child_env(known_vars, dialect, child_dialect)))
            continue

        # Start-Process (`start` in PS) joins -ArgumentList and applies redirect parameters.
        if verb in ("start-process", "saps") or (verb == "start" and dialect == "ps"):
            rt, sp_tokens = _extract_redirects(tokens)
            for tg in rt:
                queries.extend(_write(tg, cwd, config, bash))
            sp_cmd, sp_wd, sp_redirs = _start_process_command(sp_tokens)
            for tg in sp_redirs:
                queries.extend(_write(tg, cwd, config, bash))
            # Start-Process adds no shell layer, so keep depth (but never recurse on Start-Process itself).
            if sp_cmd and depth < 3 and not re.match(r"(?i)\s*(?:start-process|saps|start)(?:\s|$)", sp_cmd):
                sp_cwd = normalize_path(_prep_path(sp_wd, cwd, config, bash), cwd, first_ws) if sp_wd else cwd
                queries.extend(_run_child(sp_cmd, sp_cwd or cwd, config, depth, "ps", _child_env(known_vars, dialect, "ps")))
            continue
        if verb == "start" and dialect == "cmd":  # cmd: start ["title"] [/d dir] [/b /wait ...] command
            rest = tokens[1:]
            start_dir: str | None = None
            titled = False
            while rest and (rest[0].startswith("/") or (rest[0].startswith('"') and not titled)):
                if rest[0].startswith('"'):  # title may follow flags
                    rest.pop(0)
                    titled = True
                    continue
                flag = rest.pop(0)
                if flag.lower() == "/d" and rest:
                    start_dir = rest.pop(0)
                elif flag.lower().startswith("/d") and len(flag) > 2:
                    start_dir = flag[2:]  # `/dDIR`
            if rest and depth < 3:
                st_cwd = cwd  # child runs in the /d folder
                if start_dir:
                    st_cwd = normalize_path(_prep_path(start_dir.strip('"'), cwd, config, bash), cwd, first_ws) or cwd
                queries.extend(_classify_shell(" ".join(rest), st_cwd, config, depth, False, vars_ctx=copy_vars()))
            continue

        if verb in ("popd", "pop-location"):
            cwd = orig_cwd
            continue

        if verb in CD_VERBS:
            cd_args = [
                tokens[i].strip('"\', ') for i in range(1, len(tokens))
                if not _is_flag(tokens[i]) and not tokens[i].startswith(">")
            ]
            if cd_args and cd_args[0]:
                resolved = normalize_path(_prep_path(cd_args[0], cwd, config, bash), cwd, first_ws)
                if resolved:
                    if conditional and resolved != cwd and _ALT_CD.get() < 3:
                        # e.g. `false && cd ..`: rest of the command also runs in the old folder
                        rest_txt = cmd[stmt_end:].lstrip(" \t;&|\r\n")
                        if rest_txt:
                            alt_tok = _ALT_CD.set(_ALT_CD.get() + 1)
                            try:
                                queries.extend(_classify_shell(rest_txt, cwd, config, depth, bash, vars_ctx=copy_vars()))
                            finally:
                                _ALT_CD.reset(alt_tok)
                    cwd = resolved
            continue

        # Redirects apply in every tier.
        targets, tokens = _extract_redirects(tokens)
        for tg in targets:
            queries.extend(_write(tg, cwd, config, bash))
        if not tokens:
            continue

        stripped = _strip_runner(tokens)
        if len(stripped) != len(tokens) and stripped and \
                _is_opaque_statement(_exe_basename(stripped[0]), stripped, " ".join(stripped), None):
            queries.append(Query("run_command_opaque", "ANY", "opaque"))
        tokens = stripped
        if dialect == "cmd" and (m_sw := re.fullmatch(r"(?i)(rd|rmdir|del|erase)(/\S*)", tokens[0])):
            tokens = [m_sw.group(1), m_sw.group(2)] + tokens[1:]  # `rd/s /q build`
        verb = _exe_basename(tokens[0])
        if dialect == "ps" and verb not in _CONTROL_VERBS:
            kw = re.match(r"(?i)(elseif|if|foreach|for|while|switch|do|else|try|catch|finally)[({]", tokens[0])
            if kw:
                verb = kw.group(1).lower()

        if verb == "rge":
            queries.extend(_rge_admin(tokens[1:]))
            continue
        queries.extend(_removes_rge(tokens))

        if verb in _CONTENT_READERS:
            rnamed, rpos = _parse_operands(tokens, slash_flags=verb == "type")
            named_src = rnamed.get("path") or rnamed.get("literalpath")
            new_sources = [x for x in (named_src.split(",") if named_src else []) + rpos if x.strip()]
            if new_sources:  # `echo x | cat f.sh | bash` sends f.sh, not earlier text
                pipe_sources = new_sources
                pipe_literal, pipe_here, pipe_unknown = None, None, False
            # `cat f | cat | bash`: a reader with no file passes its input on

        if verb in _LISTER_VERBS:
            named, pos = _parse_operands(_merge_ps_groups(_listing_words(tokens)) if dialect == "ps" else tokens,
                                         slash_flags=verb == "dir")
            l_vals = [x for t in ([named[k] for k in ("path", "literalpath") if k in named] + pos)
                      for x in (_ps_array_items(t) if dialect == "ps" else _split_list(t))]
            after = next((k for k in range(si + 1, len(stmts)) if seps[k] != "|"), len(stmts))
            l_vals = _filtered_listing(verb, tokens, named, [v for v in l_vals if v], cwd, config,
                                       [s for s, _ in stmts[si + 1 : after]]) or l_vals
            if dialect == "ps" and verb in ("get-childitem", "gci", "ls", "dir"):
                l_vals = [_star_folder(v) or v for v in l_vals]
            l_zone = _zone_items(l_vals, cwd, config, bash)  # protected items first
            l_vals = l_zone + [v for v in l_vals if v and v not in l_zone]
            pipe_target = l_vals[0] if l_vals and l_vals[0] else "."
            pipe_extra = _zone_items(l_vals[1:], cwd, config, bash)[:_MAX_PIPE_EXTRA]
            pipe_all = [v for v in l_vals if v][:_MAX_PIPE_EXTRA + 1]
            if len(l_vals) > _MAX_PIPE_EXTRA + 1:
                pipe_overflow = True
            continue

        if verb in ("where-object", "?"):
            continue  # a predicate block, not an action
        if verb in _BLOCK_VERBS or verb in _CONTROL_VERBS:
            if depth < _MAX_BLOCK_DEPTH:  # blocks run in the same process: deeper than child shells
                up = pipe_target if (piped or verb in _BLOCK_VERBS or (depth and upstream is not None)) else None
                loop_var = None
                loop_overflow = False
                block_start = len(queries)
                loop_extra: list[str] = []
                fm = re.match(r"(?is)\s*foreach\s*\(\s*(\$\w+)\s+in\s+(.+?)\)\s*\{", stmt)
                if fm:
                    g_txt = fm.group(2).strip()
                    if g_txt.startswith("(") and _match_paren(g_txt, 0, False) == len(g_txt) - 1:
                        g_txt = g_txt[1:-1]  # strip one enclosing paren pair only
                    gen = _tokenize_statement(g_txt)
                    if gen and _exe_basename(gen[0]) in _LISTER_VERBS:
                        gnamed, gpos = _parse_operands(_merge_ps_groups(gen), slash_flags=_exe_basename(gen[0]) == "dir")
                        loop_var = fm.group(1)
                        g_all = [x for t in ([gnamed[k] for k in ("path", "literalpath") if k in gnamed] + gpos)
                                 for x in _ps_array_items(t)]
                        g_zone = _zone_items(g_all, cwd, config, bash)  # protected items first
                        g_all = g_zone + [v for v in g_all if v and v not in g_zone]
                        up = g_all[0] if g_all and g_all[0] else "."
                        loop_extra = [v for v in g_all[1:] if v][:_MAX_PIPE_EXTRA]
                        loop_overflow = len(g_all) > _MAX_PIPE_EXTRA + 1  # never cut silently
                lit_key: str | None = None
                if fm and not loop_var and dialect == "ps":
                    gtxt = fm.group(2).strip()
                    if gtxt.startswith("@(") and gtxt.endswith(")"):
                        gtxt = gtxt[2:-1]
                    elif gtxt.startswith("(") and _match_paren(gtxt, 0, False) == len(gtxt) - 1:
                        gtxt = gtxt[1:-1]
                    lvals = [_ps_value(x, _ps_cwd(cwd, first_ws)) for x in _split_list(gtxt)]
                    if lvals and all(v is not None for v in lvals):
                        lit_key = _var_key(fm.group(1)[1:], "ps")  # foreach over literal items
                        _set_values(known_vars, lit_key, [v for v in lvals if v is not None], replace=True,
                                    cap=_MAX_LOOP_VALUES)
                    elif re.match(r"\s*[A-Za-z]", gtxt):
                        queries.extend(nested(gtxt, depth + 1))  # the generating command runs
                cond_m = re.match(r"(?is)\s*(?:if|elseif|while|switch|until)\s*\(", stmt) if dialect == "ps" else None
                if cond_m:
                    close = _match_paren(stmt, cond_m.end() - 1, False)
                    cond = stmt[cond_m.end(): close] if close > 0 else ""
                    if re.match(r"\s*[A-Za-z][\w-]*", cond) and not re.match(r"(?i)\s*(?:true|false|null)\b", cond):
                        queries.extend(nested(cond, depth + 1))  # a command in a condition runs
                for block in _brace_blocks(stmt):
                    if loop_var:
                        block = re.sub(re.escape(loop_var) + r"\b", "$_", block, flags=re.IGNORECASE)
                    queries.extend(nested(block, depth + 1, up))
                    per_item = [v for v in dict.fromkeys([*pipe_all, *pipe_extra]) if v != up] if (
                        up is not None and up == pipe_target and not loop_var) else (loop_extra if loop_var else [])
                    budget = _LOOP_BUDGET.get()
                    for extra in per_item:  # block runs once per piped/listed item
                        if budget is not None:  # nested item loops share the command's budget
                            if budget[0] <= 0:
                                queries.append(Query("script_uninspected", "ANY", "too many items"))
                                break
                            budget[0] -= 1
                        queries.extend(nested(block, depth + 1, extra))
                over = loop_overflow or (pipe_overflow and up is not None and up == pipe_target)
                if over and _writes_any(queries[block_start:]):
                    queries.append(Query("script_uninspected", "ANY", "more listed items than RGE follows"))
                if lit_key:
                    known_vars.pop(lit_key, None)
            else:
                queries.append(Query("script_uninspected", "ANY", "blocks nested too deep"))
            continue

        if verb in DELETE_VERBS:
            d_toks = _merge_ps_groups(tokens) if dialect == "ps" else tokens
            named, pos = _parse_operands(d_toks, slash_flags=verb in _SLASH_FLAG_VERBS)
            operands: list[str] = []
            for v in (named.get("path"), named.get("literalpath")):
                if v:
                    operands.extend(_ps_array_items(v) if dialect == "ps" else [x for x in v.split(",") if x.strip()])
            for p in pos:
                operands.extend(_ps_array_items(p) if dialect == "ps" else [x for x in p.split(",") if x.strip()])
            resolved_ops: list[str] = []
            for op in operands:
                if _is_upstream_ref(op):
                    if pipe_target is not None:
                        resolved_ops.append(pipe_target)
                        resolved_ops.extend(pipe_extra)
                    else:
                        queries.append(Query("delete_file", "ANY", "ANY"))
                else:
                    resolved_ops.append(op)
            if not operands:
                if pipe_target is not None and (piped or depth):
                    resolved_ops.append(pipe_target)
                    resolved_ops.extend(pipe_extra)
                else:
                    queries.append(Query("delete_file", "ANY", "ANY"))
            if pipe_overflow and any(op == pipe_target for op in resolved_ops):
                queries.append(Query("script_uninspected", "ANY", "more listed items than RGE follows"))
            for op in resolved_ops:
                queries.extend(_delete(op, cwd, config, bash))
            recursive = _recursive_delete(verb, tokens[1:], dialect, tokens[0])
            if recursive and any(_is_whole_drive(op, cwd, config, bash) for op in resolved_ops):
                queries.append(Query("delete_file", "Protected", "a whole drive"))
            g_ex, g_in = (tuple(_unquote(x) for x in _ps_array_items(named[k])) if dialect == "ps" and k in named else ()
                          for k in ("exclude", "include"))
            for op in operands:
                if not _is_upstream_ref(op):
                    queries.extend(_glob_queries(
                        op, cwd, config, bash, recursive, recursive and (
                            bool(g_in) if dialect == "ps" else verb in ("del", "erase")), g_ex, g_in))
            if recursive:
                # Always ON ANY, emitted after per-file queries so specific asks keep their rule/message.
                queries.append(Query("delete_recursive", "ANY", "recursive delete"))
            continue

        if verb == "git":
            queries.extend(_classify_git(tokens, stmt, cwd, config, bash))
            continue

        if verb in _SINGLE_WRITERS:
            named, pos = _parse_operands(_merge_ps_groups(tokens) if dialect == "ps" else tokens)
            order = [p for p in _SINGLE_WRITERS[verb] if p not in named]
            if any(p in named for p in _PATH_PARAMS):  # e.g. -LiteralPath x 'value'
                order = [p for p in order if p not in _PATH_PARAMS]
            target = next((named[p] for p in _PATH_PARAMS if p in named), None)
            pos_map = dict(zip(order, pos))
            if target is None:
                target = next((pos_map[p] for p in _PATH_PARAMS if p in pos_map), None)
            if target is not None and dialect == "ps" and target.rstrip().endswith(",") and target in pos:
                k_t = pos.index(target)  # `Set-Content a, b x` writes a and b
                if k_t + 1 < len(pos):
                    target = target + pos[k_t + 1]
            if target is not None and dialect == "ps":  # `-Path @('a','b')` or `(Get-Item x)`
                tt = target.strip()
                inner = tt[2:-1] if tt.startswith("@(") and tt.endswith(")") else (
                    tt[1:-1] if tt.startswith("(") and tt.endswith(")") else None)
                if inner and _plain_array(inner):
                    target = inner
                elif inner and _group_lister_operands(inner):  # `Set-Content (Get-Item x) y`
                    target = ",".join(_group_lister_operands(inner) or [])
            if verb in ("new-item", "ni") and "name" in named:
                target = _join(target or ".", named["name"])
            from_pipe = False
            t_items = _split_list(target) if target is not None and dialect == "ps" else []
            if len(t_items) > 1:
                # `-Path @($_.FullName, 'x')`: substitute each unquoted upstream ref individually
                def _ref(x: str) -> bool:
                    return _is_upstream_ref(x)
                from_pipe = pipe_target is not None and any(_ref(x) for x in t_items)
                target = ",".join(pipe_target if (_ref(x) and pipe_target is not None) else x.strip() for x in t_items)
            elif target is not None and _is_upstream_ref(target):
                target, from_pipe = pipe_target, True
            if target is None and piped and pipe_target is not None:
                target, from_pipe = pipe_target, True  # piped input supplies target path
            if from_pipe:
                if pipe_overflow:
                    queries.append(Query("script_uninspected", "ANY", "more listed items than RGE follows"))
                for extra in pipe_extra:
                    queries.extend(_write(extra, cwd, config, bash))
            literal: str | None = None
            if dialect == "ps" and verb in ("set-content", "sc", "out-file") and not piped and target is not None and \
                    depth == 0 and not conditional and all(
                        not t.startswith("-") or re.fullmatch(
                            r"(?i)-(?:path|literalpath|filepath|value|inputobject|encoding|nonewline|force)(?::.*)?", t)
                        for t in tokens[1:]) and \
                    not pos[len(order):] and set(named) <= {"path", "literalpath", "filepath", "value", "inputobject",
                                                            "encoding", "nonewline", "force"}:
                vtok = named.get("value") or pos_map.get("value") if verb != "out-file" else named.get("inputobject")
                if vtok is not None and vtok.strip() in stmt_orig:  # written in the command, not a variable's value
                    literal = _ps_literal_content(vtok)
            if target is not None:
                for t in (_split_list(target) if not bash else [target]):  # `a,b` writes both
                    # PowerShell literal creator; bash keeps the statement's heredoc content (`tee f <<EOF`)
                    tok_pc = _PENDING_CONTENT.set(literal) if dialect == "ps" else None
                    try:
                        queries.extend(_write(t, cwd, config, bash))
                    finally:
                        if tok_pc is not None:
                            _PENDING_CONTENT.reset(tok_pc)
            for extra in pos[len(order):]:
                if classify_path(_prep_path(extra, cwd, config, bash), cwd, config) in _CLASS_SET:
                    queries.extend(_write(extra, cwd, config, bash))
            continue

        if verb in _MULTI_CREATORS:
            named, pos = _parse_operands(tokens)
            targets_mc = ([named["path"]] if "path" in named else []) + pos
            if "name" in named:
                targets_mc = [_join(named.get("path") or ".", named["name"])] + pos
            for t in targets_mc:
                if verb == "touch" or not _is_claude_folder(_prep_path(t, cwd, config, bash), cwd, config):  # `mkdir .claude` changes no file
                    queries.extend(_write(t, cwd, config, bash))
            continue

        if verb in _COPIERS or verb in _MOVERS or verb == "robocopy":
            named, pos = _parse_operands(_merge_ps_groups(tokens) if dialect == "ps" else tokens,
                                         slash_flags=verb in _SLASH_FLAG_VERBS)
            sources: list[str] = []
            mirror_delete = False
            if verb == "robocopy":
                dest = pos[1] if len(pos) >= 2 else None
                mirror_delete = bool(dest) and any(t.lower() in ("/mir", "/purge") for t in tokens)
                if dest and len(pos) > 2:  # `robocopy src dst names...` writes dst/<name>
                    queries.extend(_dest_children(_unquote(dest).rstrip("/\\") + "/", pos[2:], cwd, config, bash))
            else:
                src_named = named.get("path") or named.get("literalpath")
                dest = named.get("destination")
                if dest is None:
                    if src_named is not None:
                        # `-Path a, b dest`: the list continues into the positionals; the last one is the destination
                        dest = pos[-1] if pos else "."
                        sources = [src_named] + pos[:-1]
                    elif len(pos) >= 2:
                        dest, sources = pos[-1], pos[:-1]
                    else:
                        dest, sources = ".", pos
                else:
                    sources = ([src_named] if src_named else []) + pos
                if dest is not None and _is_upstream_ref(dest) and (piped or depth) and pipe_target is not None:
                    dest = pipe_target  # `-Destination $_.FullName` is the listed item (file or folder)
                sources = [s for tok in sources for s in (  # `a,b` is a PowerShell array
                    _ps_array_items(tok) if dialect == "ps" else _split_list(tok))]
                if (piped or depth) and pipe_target is not None and (
                        (piped and not sources) or any(_is_upstream_ref(x) for x in sources)):
                    sources = list(dict.fromkeys([x for x in sources if not _is_upstream_ref(x)] + [
                        pipe_target, *pipe_all, *pipe_extra]))
                    if pipe_overflow:
                        queries.append(Query("script_uninspected", "ANY", "more listed items than RGE follows"))
            if verb in ("cp", "mv"):  # GNU target-directory forms
                tdir = None
                for i, t in enumerate(tokens[1:], 1):
                    if t.startswith("--target-directory="):
                        tdir = t.split("=", 1)[1]
                    elif t == "--target-directory" and i + 1 < len(tokens):
                        tdir = tokens[i + 1]
                    elif re.fullmatch(r"-[a-zA-Z]*t", t) and i + 1 < len(tokens):
                        tdir = tokens[i + 1]
                    elif re.fullmatch(r"-t.+", t):
                        tdir = t[2:]
                if tdir:
                    dest = tdir
                    sources = [p for p in pos if p != tdir]
                    queries.extend(_dest_children(_unquote(dest).rstrip("/\\") + "/", sources, cwd, config, bash))
            root_targets = (
                _root_dest_targets(dest, sources, tokens, cwd, config, bash) if verb in _ROOT_DEST_VERBS else None
            )
            ws_root = config.workspace_roots[0].rstrip("/") if config.workspace_roots else ""
            if (piped or depth) and pipe_target is not None and verb in _ROOT_DEST_VERBS and dest and _workspace_rel_path(
                    _prep_path(dest, cwd, config, bash), cwd, config) == "":  # a listed folder stands for the files in it
                listed = [f"{s}/*" if s in (pipe_target, *pipe_all, *pipe_extra) and _is_local(d) and os.path.isdir(d) else s for s, d in (
                    (s, normalize_path(_prep_path(s, cwd, config, bash), cwd, ws_root)) for s in sources)]
                root_targets = None if listed != sources else root_targets
                fill_from = listed
            else:
                fill_from = sources
            if root_targets is None and not mirror_delete:
                fill = _fill_targets(verb, dest, pos[:1] if verb == "robocopy" and len(pos) == 2 else fill_from, tokens, cwd, config, bash)
                root_targets = fill[0] if fill else None
                if fill and f"{ws_root}/.git" in fill[0] and os.path.exists(f"{ws_root}/.git"):
                    queries.append(Query("script_uninspected", "ANY", "copying a .git folder over the project's own"))
                if fill and fill[1]:
                    queries.append(Query("script_uninspected", "ANY", "copying files into the project folder that RGE cannot see yet"))
            if root_targets is not None:
                for t in root_targets:
                    queries.extend(_write(t, cwd, config, bash))
            elif dest:
                queries.extend(_write(dest, cwd, config, bash))
                queries.extend(_dest_children(dest, sources, cwd, config, bash))
            if verb == "robocopy" and pos and any(t.lower() in ("/mov", "/move") for t in tokens):
                queries.extend(_delete(pos[0], cwd, config, bash))
            if mirror_delete and dest:
                queries.extend(_delete(dest, cwd, config, bash))
            if verb in _MOVERS:
                g_ex, g_in = (tuple(_unquote(x) for x in _ps_array_items(named[k])) if dialect == "ps" and k in named
                              else () for k in ("exclude", "include"))
                for s in sources:
                    queries.extend(_delete(s, cwd, config, bash))
                    if not (piped and s == pipe_target):
                        queries.extend(_glob_queries(s, cwd, config, bash, dialect != "cmd", False, g_ex, g_in))
            continue

        if verb in _RENAMERS:
            named, pos = _parse_operands(tokens, slash_flags=verb in _SLASH_FLAG_VERBS)
            src_named = named.get("path") or named.get("literalpath")
            if src_named is not None:
                src, new = src_named, named.get("newname") or (pos[0] if pos else None)
            else:
                src = pos[0] if pos else None
                new = named.get("newname") or (pos[1] if len(pos) >= 2 else None)
                if (piped or depth) and pipe_target is not None and (
                        src is None or (len(pos) == 1 and "newname" not in named)):
                    src, new = "$_", named.get("newname") or (pos[0] if pos else None)
            if (piped or depth) and pipe_target is not None and src is not None and _is_upstream_ref(src):
                # `Get-Item x | Rename-Item -NewName y` or `-Path $_` renames each listed item
                if pipe_overflow:
                    queries.append(Query("script_uninspected", "ANY", "more listed items than RGE follows"))
                for item in dict.fromkeys([pipe_target, *pipe_all, *pipe_extra]):
                    queries.extend(_delete(item, cwd, config, bash))
                    if new:
                        queries.extend(_write(_join(_dirname(item), new), cwd, config, bash))
                continue
            if src is not None:
                queries.extend(_delete(src, cwd, config, bash))
                queries.extend(_glob_queries(src, cwd, config, bash, True))
                if new:
                    queries.extend(_write(_join(_dirname(src), new), cwd, config, bash))
            continue

        # Local script files run by PowerShell, bash/sh/zsh/dash, or directly by name.
        if verb in ("powershell", "pwsh"):
            from rge.agy.script_scan import lang_by_ext

            ps_file: str | None = None
            ps_rest: list[str] = []
            for i in range(1, len(tokens)):
                low = tokens[i].lower()
                if low in _PS_FILE_SWITCHES and i + 1 < len(tokens):
                    ps_file, ps_rest = tokens[i + 1], tokens[i + 2 :]
                    break
                if ":" in low and low.split(":", 1)[0] in _PS_FILE_SWITCHES:
                    ps_file, ps_rest = tokens[i].split(":", 1)[1], tokens[i + 1 :]
                    break
                if not low.startswith("-") and lang_by_ext(tokens[i]) == "ps":
                    ps_file, ps_rest = tokens[i], tokens[i + 1 :]  # `pwsh x.ps1`: first positional is the file
                    break
            if ps_file is not None:
                queries.extend(_inspect_queries(ps_file, "ps", cwd, config, bash, depth))
                queries.extend(_scan_mentions([verb, *ps_rest], " ".join(ps_rest), cwd, config, bash))
                continue
        if verb in ("bash", "sh", "zsh", "dash") and not any(
            re.match(r"^-[a-z]*[cn]$", t) for t in _bash_opts(tokens)  # `bash x.sh -c`
        ):  # -c (also -lc, -ec): command string; -n: syntax check only
            ops: list[str] = []
            k_b = 1
            while k_b < len(tokens):
                t_b = tokens[k_b]
                if t_b in _BASH_VALUE_OPTS:
                    k_b += 2
                    continue
                if not t_b.startswith(("-", "+")):
                    ops.append(t_b)
                k_b += 1
            if ops:
                if ops[0].startswith(("<(", ">(")) or (ops[0] == "<" and len(ops) > 1 and ops[1].startswith("<(")):
                    # `bash <(curl ...)` runs another program's output
                    queries.append(Query("run_command_opaque", "ANY", "a shell runs the output of another program"))
                    continue
                queries.extend(_inspect_queries(ops[0], "sh", cwd, config, bash, depth))
                queries.extend(_scan_mentions([verb, *ops[1:]], " ".join(ops[1:]), cwd, config, bash))
                continue
        if verb not in _PY_INTERPS and verb != "node":
            from rge.agy.script_scan import lang_by_ext

            direct_lang = lang_by_ext(tokens[0])
            # A quoted path alone at PowerShell level is a string (it is printed); it runs unquoted, after &, with
            # arguments, or inside cmd/bash.
            quoted = tokens[0].startswith(('"', "'"))
            if direct_lang and (call_op or not quoted or len(tokens) > 1 or bash or depth > 0):
                queries.extend(_inspect_queries(tokens[0], direct_lang, cwd, config, bash, depth))
                queries.extend(_scan_mentions(tokens, stmt, cwd, config, bash))
                continue

        if verb in _PY_INTERPS or verb == "node":
            stdin_files = list(pipe_sources) if piped else []
            for k_lt, tok_lt in enumerate(tokens):
                if tok_lt == "<" or (tok_lt.startswith("<") and len(tok_lt) > 1 and not tok_lt.startswith("<<")):
                    target_lt = tokens[k_lt + 1] if tok_lt == "<" and k_lt + 1 < len(tokens) else tok_lt[1:]
                    if target_lt:
                        stdin_files = [target_lt]
                    tokens = tokens[:k_lt] + tokens[k_lt + (2 if tok_lt == "<" else 1) :]
                    break
            at = cmd.find(stmt)
            rest = cmd[at:] if at >= 0 else stmt
            piped_text = pipe_here if pipe_here is not None else (None if stdin_files else pipe_literal)
            if piped and pipe_unknown and pipe_here is None and not stdin_files and \
                    _parse_interpreter(tokens)[0] == "stdin":
                queries.append(Query("script_uninspected", "ANY", "text sent to an interpreter that RGE cannot follow"))
            queries.extend(
                _classify_interpreter(tokens, stmt, cwd, config, bash, depth, piped_text if piped else None, rest,
                                      stdin_files)  # e.g. `echo "code" | python -`
            )
            continue

        out_file = _option_value(tokens, ("-outfile",), prefix_ok=True)
        if verb in ("curl",):
            # curl -o <file> writes a file; -O keeps the remote name (in --output-dir if given)
            out_file = out_file or _option_value(tokens, ("--output-dir",))
            out_file = out_file or _option_value(tokens, ("-o", "--output"), attached=True, case=True)
        if verb in ("wget",):
            out_file = out_file or _option_value(tokens, ("-O", "--output-document"), attached=True, case=True)
            out_file = out_file or _option_value(tokens, ("-P", "--directory-prefix"), attached=True, case=True)
        if verb == "sort":
            out_file = out_file or _option_value(tokens, ("-o", "--output", "/o"), attached=True)
        if out_file:
            queries.extend(_write(out_file, cwd, config, bash))

        if sep_after == "|" and (verb in ("echo", "write-output", "printf") or (verb == "print" and dialect == "bash")):
            pipe_literal = _echo_text(verb, tokens, dialect)  # e.g. `echo 'cmd' | powershell -Command -`
            pipe_here, pipe_sources = None, []
            # Text RGE cannot follow (including partly known text) asks if a shell runs it.
            pipe_unknown = pipe_literal is None or isinstance(pipe_literal, _InexactText)
        if verb in READ_VERBS or verb in _READ_VERBS_EXTRA or verb in ("sort", "curl", "wget", "iwr", "invoke-webrequest", "invoke-restmethod", "irm") or (
                verb == "print" and dialect == "bash"):  # zsh `print` only writes via redirect (unlike Windows)
            continue
        if verb == "find" and not any(t.lower() in _FIND_WRITE_FLAGS for t in tokens[1:]):
            continue
        if verb == "find":
            queries.extend(_find_deletes(tokens, cwd, config, bash))
        if verb == "sed":  # `sed -n 1,40p f` reads; -i/--in-place and `w file` commands write
            queries.extend(_sed_writes(tokens, cwd, config, bash))
            continue

        queries.extend(_scan_words(tokens, stmt, cwd, config, bash))

    for _, inner in subs:  # offsets not matched to a statement (rewritten text): use end cwd
        queries.extend(nested(inner, depth + 1))
    return queries


_SED_ADDR = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\]|\\.)*/[IM]*)"
_SED_RANGE = r"(?:" + _SED_ADDR + r"(?:\s*,\s*(?:" + _SED_ADDR + r"|[+~]\d+))?)?\s*!?\s*"
# `w` filename runs to the end of the line (spaces and `;` included).
_SED_W_CMD = re.compile(r"(?:^|[;{}\n])\s*" + _SED_RANGE + r"[wW]\s*([^\n]+)")
_SED_E_CMD = re.compile(r"(?:^|[;{}\n])\s*" + _SED_RANGE + r"e(?:\s|;|$)")  # `e [command]` runs a command
_SED_S_START = re.compile(r"(?:^|[;{}\n\s!])\s*" + _SED_RANGE + r"s([^\\\n\w\s])")  # address may precede s


def _sed_scan(script: str) -> tuple[list[str], bool]:
    """Return (written files, executes commands) for a sed script (`w`/`W`/`e` and `s///we`).

    Limit: `;w file` inside replacement text is treated as a `w` command (conservative).
    """
    targets = [m.group(1).strip() for m in _SED_W_CMD.finditer(script)]
    executes = bool(_SED_E_CMD.search(script))
    k = 0
    while True:
        m = _SED_S_START.search(script, k)
        if not m:
            break
        d = m.group(m.lastindex or 1)
        pos = m.end()
        parts, cur = 0, pos
        while cur < len(script) and parts < 2:
            if script[cur] == "\\":
                cur += 2
                continue
            if script[cur] == d:
                parts += 1
            cur += 1
        if parts == 2:
            fm = re.match(r"([gpiImMe0-9]*)(?:w\s*([^\n]+))?", script[cur:])
            if fm and "e" in fm.group(1):
                executes = True
            if fm and fm.group(2):
                targets.append(fm.group(2).strip())
        k = max(cur, pos)
    return targets, executes


def _sed_backup(suffix: str, f: str) -> str:
    """GNU sed -i backup name: `*` in the suffix is the file's base name; a suffix with `/` names a folder."""
    s = suffix.replace("'", "").replace('"', "")
    base = f.replace("\\", "/").rsplit("/", 1)
    if "*" in s:
        name = s.replace("*", base[-1])
        if "/" in name:
            return name
        return (base[0] + "/" + name) if len(base) == 2 else name
    return f + s


def _sed_writes(tokens: list[str], cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    toks = [_unquote(t) for t in tokens[1:]]
    scripts: list[str] = []
    files: list[str] = []
    script_files: list[str] = []
    inplace = False
    suffix = ""
    k = 0
    while k < len(toks):
        t = toks[k]
        if t in ("-e", "--expression"):
            if k + 1 < len(toks):
                scripts.append(toks[k + 1])
            k += 2
            continue
        if t in ("-f", "--file"):
            if k + 1 < len(toks):
                script_files.append(toks[k + 1])
            k += 2
            continue
        if t.startswith("--expression="):
            scripts.append(t.split("=", 1)[1])
        elif t.startswith("--file="):
            script_files.append(t.split("=", 1)[1])
        elif t == "--in-place" or t.startswith("--in-place="):
            inplace = True
            suffix = t.split("=", 1)[1] if "=" in t else ""
        elif t.startswith("-") and len(t) > 1 and not t.startswith("--"):
            flags = t[1:]
            for j, ch in enumerate(flags):  # -ni, -i.bak, -es/a/b/ (attached script), -E
                if ch in "ef":
                    rest = flags[j + 1 :]
                    if not rest and k + 1 < len(toks):
                        rest = toks[k + 1]
                        k += 1
                    if rest:
                        (scripts if ch == "e" else script_files).append(rest)
                    break
                if ch == "i":
                    inplace = True
                    suffix = flags[j + 1 :]  # the rest is a backup suffix
                    break
        elif not t.startswith("-"):
            files.append(t)
        k += 1
    if not scripts and not script_files and files:
        scripts.append(files.pop(0))
    qs: list[Query] = []
    for sf in script_files:  # script file commands are not read
        qs.append(Query("script_uninspected", "ANY", f"sed script file {sf}: not inspected"))
    for sc in scripts:
        targets, executes = _sed_scan(sc)
        if executes:
            qs.append(Query("script_uninspected", "ANY", "sed e command: runs a shell command"))
        for tgt in targets:
            if tgt not in ("/dev/stdout", "/dev/stderr"):
                qs.extend(_write(tgt, cwd, config, bash))
    if inplace:
        for f in files:
            qs.extend(_write(f, cwd, config, bash))
            if suffix:
                qs.extend(_write(_sed_backup(suffix, f), cwd, config, bash))
    return qs


def _option_value(
    tokens: list[str], names: tuple[str, ...], attached: bool = False, prefix_ok: bool = False, case: bool = False
) -> str | None:
    for k, tok in enumerate(tokens[1:], start=1):
        t = tok if case else tok.lower()
        for name in names:
            nm = name if case else name.lower()
            if t == nm or (prefix_ok and len(t) > 3 and nm.startswith(t)):
                return tokens[k + 1] if k + 1 < len(tokens) else None
            if t.startswith(nm + "=") or (prefix_ok and t.startswith(nm + ":")):
                return tok.split("=", 1)[1] if "=" in tok else tok.split(":", 1)[1]
            if attached and len(nm) == 2 and t.startswith(nm) and len(t) > 2 and not t.startswith("--"):
                return tok[2:]
    return None


def _git_options(args: list[str], value_letters: str = "", value_longs: tuple[str, ...] = ()) -> tuple[set[str], list[str]]:
    """The short option letters and the long options in `args` up to `--`, without the values options take
    (`-bfix`, `-b fix`, `--orphan fix`). For questions only: what git reads differently here must not allow more."""
    letters: set[str] = set()
    longs: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a == "--":
            break
        elif a.startswith("--"):
            longs.append(a)
            skip = any(_has_long([a], v, 4) for v in value_longs)
        elif a.startswith("-"):
            for i, ch in enumerate(a[1:], start=1):
                letters.add(ch)
                if ch in value_letters:
                    skip = i == len(a) - 1
                    break
    return letters, longs


def _has_long(longs: list[str], option: str, shortest: int) -> bool:
    """git accepts a shortened long option (`--har`); `shortest` is the length from which it counts."""
    return any(len(a) >= shortest and option.startswith(a) for a in longs)


def _checkout_restores_files(args: list[str], letters: set[str], longs: list[str], cwd: str | None, config: PathConfig, bash: bool) -> bool:
    """`git checkout -- f`, `git checkout HEAD f`, `git checkout .`: overwrites files with an older version; a branch switch does not."""
    if letters & set("bBth") or {"--ours", "--theirs", "--help"} & set(longs) or _has_long(longs, "--orphan", 4) or _has_long(longs, "--track", 4):
        return False
    if "--" in args:
        return args.index("--") < len(args) - 1
    ops = [_unquote(a) for a in args if not a.startswith("-") and not re.match(r"\d?>", a)]
    if len(ops) != 1:
        return len(ops) > 1
    if ops[0] == "." or ops[0].startswith(("./", ".\\", "../", "..\\")) or "*" in ops[0]:
        return True
    full = normalize_path(_prep_path(ops[0], cwd, config, bash), cwd, config.workspace_roots[0] if config.workspace_roots else "")
    return _is_local(full) and os.path.exists(full)


def _classify_git(tokens: list[str], stmt: str, cwd: str | None, config: PathConfig, bash: bool) -> list[Query]:
    queries: list[Query] = []
    git_parsed = _extract_git_subcommand(tokens)
    if git_parsed is None:
        return queries
    raw_sub, sub_args = git_parsed
    sub_lower = raw_sub.lower().removesuffix(".exe")  # on Windows `git push.exe` runs `git push`
    sub_action = re.sub(r"[^a-z0-9_]", "_", sub_lower)
    if not re.search(r"[a-z0-9]", sub_action):
        return queries
    sub_idx = next((i for i, t in enumerate(tokens) if t.strip("\"'") == raw_sub), 1)
    for i in range(1, sub_idx):
        if tokens[i] == "-C" and i + 1 < sub_idx:
            base = normalize_path(_prep_path(tokens[i + 1], cwd, config, bash), cwd, config.workspace_roots[0] if config.workspace_roots else "")
            if base:
                cwd = base

    if sub_lower == "push":
        if any(a in ("-n", "--dry-run", "-h", "--help") for a in sub_args):
            queries.append(Query("git_push_dryrun", "ANY", "git push --dry-run"))
            return queries
        queries.append(Query("git_push", "ANY", "git push"))
        if any(
            a in ("--force", "--force-with-lease")
            or a.startswith("--force-with-lease=")
            or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
            or (not a.startswith("-") and a.startswith("+") and len(a) > 1)
            for a in sub_args
        ):
            queries.append(Query("git_push_force", "ANY", "git push --force"))
        return queries

    queries.append(Query(f"git_{sub_action}", "ANY", f"git {sub_lower}"))
    # These can discard untracked or freshly added files (including .agents/hooks.json).
    if sub_lower == "reset":
        _, longs = _git_options(sub_args)
        if _has_long(longs, "--hard", 3) or _has_long(longs, "--merge", 4):  # --merge drops staged files as well
            queries.append(Query("git_reset_hard", "ANY", "git reset --hard"))
    if sub_lower in ("checkout", "switch"):  # forced: drops staged files like a hard reset
        letters, longs = _git_options(sub_args, "bB" if sub_lower == "checkout" else "cC",
                                      ("--orphan", "--create", "--force-create"))
        if "f" in letters or _has_long(longs, "--force", 3) or _has_long(longs, "--discard-changes", 4):
            queries.append(Query("git_reset_hard", "ANY", f"git {sub_lower} --force"))
        elif sub_lower == "checkout" and _checkout_restores_files(sub_args, letters, longs, cwd, config, bash):
            queries.append(Query("git_reset_hard", "ANY", "git checkout -- <files>"))
    if sub_lower == "restore":
        letters, longs = _git_options(sub_args, "s", ("--source",))
        index_only = ("S" in letters or _has_long(longs, "--staged", 4)) and not ("W" in letters or _has_long(longs, "--worktree", 3))
        if not (index_only or "h" in letters or {"--help", "--ours", "--theirs"} & set(longs)):
            queries.append(Query("git_reset_hard", "ANY", "git restore <files>"))
    if sub_lower == "stash" and not (
        sub_args and sub_args[0] in _GIT_STASH_KEEPS_FILES
        or len(sub_args) == 2 and sub_args[0] in ("push", "save") and sub_args[1] in ("-h", "--help")
    ):
        queries.append(Query("git_stash_push", "ANY", "git stash"))
    if sub_lower == "clean":
        # Dry runs ask too: git/shell flag edge cases can disguise a real clean that deletes hook files.
        if sub_args not in (["-h"], ["--help"]):
            queries.append(Query("git_clean_force", "ANY", "git clean --force"))

    if sub_lower == "rm":
        if "--cached" not in sub_args:
            for a in sub_args:
                if a != "--" and not a.startswith("-"):
                    queries.extend(_delete(a, cwd, config, bash))
        return queries
    if sub_lower == "mv":
        ops = [a for a in sub_args if a != "--" and not a.startswith("-")]
        if len(ops) >= 2:
            for s in ops[:-1]:
                queries.extend(_delete(s, cwd, config, bash))
            queries.extend(_write(ops[-1], cwd, config, bash))
            queries.extend(_dest_children(ops[-1], ops[:-1], cwd, config, bash))
        return queries
    if sub_lower == "config":
        v = _option_value(["git", *sub_args], ("--file", "-f"))
        if v:
            queries.extend(_write(v, cwd, config, bash))
        return queries
    if sub_lower in _GIT_OUTPUT_SUBS:
        v = _option_value(["git", *sub_args], ("--output",))
        if sub_lower == "format-patch":
            v = v or _option_value(["git", *sub_args], ("-o", "--output-directory"), attached=True)
        if v:
            queries.extend(_write(v, cwd, config, bash))
        if sub_lower != "format-patch":
            return queries
    if sub_lower in _GIT_NO_SCAN_SUBS:
        return queries
    if sub_lower == "stash" and sub_args and sub_args[0] in ("show", "list"):
        return queries
    # Index-only forms: `git reset [<tree>] <paths>` without --hard/--merge/--keep, `git restore --staged`
    if sub_lower == "reset" and not ({"--hard", "--merge", "--keep"} & set(sub_args)):
        return queries
    if sub_lower == "restore" and ({"--staged", "-S"} & set(sub_args)) and not ({"--worktree", "-W"} & set(sub_args)):
        return queries

    scan_tokens = tokens[:1] + tokens[sub_idx + 1 :]
    if sub_lower in ("checkout", "switch"):
        cleaned: list[str] = [scan_tokens[0]]
        skip = False
        for a in scan_tokens[1:]:
            if skip:
                skip = False
                continue
            if a in ("-b", "-B", "-c", "-C", "--orphan", "--create", "--force-create"):
                skip = True
                continue
            if a[:2] in ("-b", "-B", "-c", "-C") and len(a) > 2 and not a.startswith("--"):
                continue  # attached branch name: -bdocs/feature
            cleaned.append(a)
        scan_tokens = cleaned
    scan_stmt = " ".join(scan_tokens)
    if sub_lower in _GIT_MESSAGE_SUBS:
        stripped = _strip_git_message_tokens(scan_tokens)
        if len(stripped) != len(scan_tokens):
            scan_tokens, scan_stmt = stripped, " ".join(stripped)
    queries.extend(_scan_mentions(scan_tokens, scan_stmt, cwd, config, bash))
    return queries


def _classify_interpreter(
    tokens: list[str],
    stmt: str,
    cwd: str | None,
    config: PathConfig,
    bash: bool,
    depth: int,
    here: str | None,
    rest: str | None = None,
    stdin_files: list[str] | None = None,
) -> list[Query]:
    from rge.agy.inline_code import node_inline, python_inline

    verb = _exe_basename(tokens[0])
    is_node = verb == "node"
    lang = "node" if is_node else "python"
    mode, payload, extra = _parse_interpreter(tokens)
    if mode == "info":
        return []
    if mode == "stdin":
        if here is None:
            if stdin_files:
                found_in: list[Query] = []
                for sf in stdin_files:
                    found_in.extend(_inspect_queries(sf, lang, cwd, config, bash, depth))
                return found_in + _scan_mentions(tokens, stmt, cwd, config, bash)
            return _scan_mentions(tokens, stmt, cwd, config, bash)
        mode, payload = "inline", here
    if mode == "inline":
        # Take the code as the rest of the statement after the switch: agents write \" inside "...",
        # which ends a token early, so the code token alone can be a truncated prefix.
        sw = r"(?:-e|--eval|-p|--print)" if is_node else r"-c"
        m = re.search(r"(?:^|\s)" + sw + r"(?=[\s\"']|$)\s*(.*)$", rest or stmt, re.DOTALL) if here is None else None
        code = m.group(1).strip() if m else (payload or "")
        if m and code[:1] in ('"', "'"):
            # Stop at the closing quote so outer redirects/statements (e.g. `> report.txt`) stay separate.
            q, j = code[0], 1
            while j < len(code) and not (code[j] == q and not _escaped_quote(code, j, q)):
                j += 1
            if j < len(code):
                code = code[: j + 1]
        double_quoted = len(code) >= 2 and code[0] == code[-1] == '"'
        if len(code) >= 2 and code[0] == code[-1] and code[0] in ('"', "'"):
            code = code[1:-1]
        if double_quoted:
            # Unescape `\"` (and PS backticks) to match what the interpreter receives (`open(\"docs/a.md\",\"w\")`).
            if _DIALECT.get() == "ps":
                code = re.sub(r"`(.)", r"\1", code)
            code = code.replace('\\"', '"')
        verdict = node_inline(code) if is_node else python_inline(code)
        queries: list[Query] = []
        if depth < 3:
            for nested in verdict.nested_commands:
                queries.extend(_classify_shell(nested, cwd, config, depth + 1, bash))
        if verdict.has_sink:
            literals = [s for s in verdict.strings if len(s) <= 300]
            # Whole literals ('docs') and path-like substrings inside them ("see docs/a.md") are candidates,
            # also for here-string code, which is not part of the statement text.
            literal_text = " ".join('"' + s.replace('"', " ") + '"' for s in literals)
            found = _scan_mentions(tokens, stmt, cwd, config, bash)
            found += _scan_mentions([verb, *literals], literal_text, cwd, config, bash)
            # Inline code is not flow-checked, so climbs (`..`, dirname, parent) promote AgentInstructions to Protected.
            climbs = _CLIMB.search(code) is not None or \
                _config_name_joined(code, literals)
            for lit in literals:  # unexpanded prefixes like `os.environ['R'] + '/.claude/x'`
                if re.match(r"[\\/]", lit):
                    found.extend(Query("script_write", cls, "inline code: a path with an unknown start")
                                 for cls in _bare_zone_classes(lit, config))
            if climbs and _climbs_to_switch(code, literals, config, _runs_in_claude(cwd, config)):
                found.append(Query("write_file", "Protected", "a protected file in .claude"))
            queries.extend(Query(q.action, "Protected", q.display) if climbs and q.resource == "AgentInstructions"
                           else q for q in found)
        return queries
    if mode == "module":
        module = (payload or "").strip("\"'")
        if module in ("rge", "rge.cli", "rge.__main__"):
            return _rge_admin(extra)
        if removed := _removes_rge([module.split(".", 1)[0], *extra]):
            return removed
        if module in _PY_READONLY_MODULES or (module == "pip" and extra and extra[0] in _PIP_READONLY):
            # a local module of the same name shadows the tool (python -m searches the cwd first)
            return _inspect_queries(module, "pymod", cwd, config, bash, depth)
        found: list[Query] = []
        if module.split(".", 1)[0] not in _TEST_RUNNER_MODULES:
            found = _inspect_queries(module, "pymod", cwd, config, bash, depth)  # inspect local module
        return found + _scan_words([module, *extra], " ".join(extra), cwd, config, bash)
    # script: inspect file; remaining args may be written by the script
    return _inspect_queries(payload or "", lang, cwd, config, bash, depth) + _scan_mentions(
        [verb, *extra], " ".join(extra), cwd, config, bash
    )


def _adapt_path_tool(
    tool_name: str,
    action: str,
    path_keys: tuple[str, ...],
    args: dict[str, Any],
    cwd: str | None,
    config: PathConfig,
) -> AdaptResult:
    path_key = next((k for k in path_keys if k in args), None)
    if path_key is None:
        return AdaptResult(
            kind="governed",
            queries=(Query(action, "Protected", "unresolvable"),),
            summary=_clean_str(tool_name),
        )
    path_val = args[path_key]
    queries = tuple(_expand_path_queries(action, path_val, cwd, config))
    summary_path = path_val if isinstance(path_val, str) else ""
    return AdaptResult(
        kind="governed",
        queries=queries,
        summary=_clean_str(f"{tool_name} {summary_path}".strip()),
    )


def _run_command_queries(cmd: str, cwd: str | None, config: PathConfig) -> list[Query]:
    """Classify one shell command line, with its own script-scan budget."""
    from rge.agy.script_scan import Budget

    scan_state: dict[str, Any] = {"budget": Budget(), "written": [], "command": cmd}
    scan_token = _SCAN.set(scan_state)
    try:
        return list(_classify_top(cmd, cwd, config) + _scan_finish(scan_state))
    finally:
        _SCAN.reset(scan_token)


def adapt(payload: dict, config: PathConfig) -> AdaptResult:
    try:
        if not isinstance(payload, dict) or not isinstance(config, PathConfig):
            raise ValueError("Invalid payload or config")

        art_dir = payload.get("artifactDirectoryPath")
        if isinstance(art_dir, str) and art_dir.strip() and art_dir != config.artifact_dir:
            # replace() keeps all other PathConfig fields (protected_names, exempt_dirs, instruction_names, home_dir).
            config = dataclasses.replace(config, artifact_dir=art_dir.strip())

        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            raise ValueError("toolCall must be a dict")
        tool_name = tool_call.get("name")
        if not isinstance(tool_name, str):
            raise ValueError("tool name must be a string")
        args = tool_call.get("args")
        if not isinstance(args, dict):
            raise ValueError("args must be a dict")

        # a non-blank args.Cwd wins; otherwise use the payload's top-level cwd (the agent's working directory)
        cwd = args.get("Cwd") if isinstance(args.get("Cwd"), str) and args["Cwd"].strip() else None
        if cwd is None:
            payload_cwd = payload.get("cwd")
            if isinstance(payload_cwd, str) and payload_cwd.strip():
                cwd = payload_cwd.strip()
        category = TOOL_TABLE.get(tool_name)

        if category in _PATH_TOOL_SPECS:
            action, path_keys = _PATH_TOOL_SPECS[category]
            return _adapt_path_tool(tool_name, action, path_keys, args, cwd, config)

        if category == "shell_exec":
            # argument names are not verified: read every spelling, classify each distinct command in each
            # distinct folder, and ask when the fields disagree or one is not text
            own = Query("shell_exec", "ANY", "ANY")
            present = [args[k] for k in ("CommandLine", "Command", "command") if args.get(k) is not None]
            cmds = list(dict.fromkeys(v for v in present if isinstance(v, str) and v.strip()))
            if not cmds:
                return AdaptResult(kind="governed", queries=(
                    Query("script_uninspected", "ANY", "shell_exec: a shell tool whose command RGE cannot find"), own),
                    summary=_clean_str(tool_name))
            dirs = list(dict.fromkeys(v.strip() for v in (args.get("Cwd"), args.get("cwd"))
                                      if isinstance(v, str) and v.strip())) or [cwd]
            found: list[Query] = []
            for c in cmds:
                for d in dirs:
                    found += _run_command_queries(c, d, config)
            if len(cmds) > 1 or len(dirs) > 1 or any(not isinstance(v, str) for v in present):
                found.append(Query("script_uninspected", "ANY",
                                   "shell_exec: command or folder fields that disagree; RGE checked each one"))
            return AdaptResult(
                kind="governed",
                queries=tuple(dict.fromkeys([*found, Query("run_command", "ANY", "ANY"), own])),
                summary=_clean_str(f"{tool_name} {cmds[0][:120]}".strip()),
            )

        if category == "unverified_writer":
            return AdaptResult(kind="governed", queries=(
                Query("script_uninspected", "ANY", f"{_clean_str(tool_name)}: a tool that changes files, not seen in "
                                                   "recorded calls; its arguments are not read"),
                Query(_sanitize_action(tool_name), "ANY", "ANY")), summary=_clean_str(tool_name))

        if category == "run_command":
            cmd = args.get("CommandLine")
            if not isinstance(cmd, str):
                raise ValueError("CommandLine must be a string")
            shell_queries = _run_command_queries(cmd, cwd, config)
            queries_tuple = tuple(dict.fromkeys([*shell_queries, Query("run_command", "ANY", "ANY")]))
            return AdaptResult(
                kind="governed",
                queries=queries_tuple,
                summary=_clean_str(f"{tool_name} {cmd[:120]}".strip()),
            )

        if category == "call_mcp_tool":
            server = _clean_resource_arg(args, "ServerName")
            tool = _clean_resource_arg(args, "ToolName")
            if server and tool:
                combined = f"{server}.{tool}"[:200]
                queries_tuple = (
                    Query("mcp_call", combined, combined),
                    Query("mcp_call", server, server),
                )
            elif server:
                queries_tuple = (Query("mcp_call", server, server),)
            else:
                queries_tuple = (Query("mcp_call", "ANY", "ANY"),)
            return AdaptResult(kind="governed", queries=queries_tuple, summary=_clean_str(tool_name))

        if tool_name.startswith("mcp_"):
            raw_target = _clean_str(tool_name[4:]).strip()
            target = _sanitize_resource(raw_target) if raw_target else "ANY"
            return AdaptResult(
                kind="governed",
                queries=(Query("mcp_call", target, target),),
                summary=_clean_str(tool_name),
            )

        if category == "search_web":
            dom = _clean_resource_arg(args, "domain") or "ANY"
            return AdaptResult(
                kind="governed",
                queries=(Query("search_web", dom, dom),),
                summary=_clean_str(tool_name),
            )

        if category == "read_url_content":
            host = _extract_host(args.get("Url") if "Url" in args else args.get("url"))
            return AdaptResult(
                kind="governed",
                queries=(Query("read_url_content", host, host),),
                summary=_clean_str(tool_name),
            )

        if category == "browser_url" or tool_name.startswith("browser_"):
            action = _sanitize_action(tool_name)
            if tool_name == "browser_subagent":
                host = "ANY"
            else:
                host = _extract_host(args.get("Url") if "Url" in args else args.get("url"))
            return AdaptResult(
                kind="governed",
                queries=(Query(action, host, host),),
                summary=_clean_str(tool_name),
            )

        if category == "invoke_subagent":
            sub = _clean_resource_arg(args, "TypeName", "Role") or "ANY"
            return AdaptResult(
                kind="governed",
                queries=(Query("invoke_subagent", sub, sub),),
                summary=_clean_str(tool_name),
            )

        if category == "send_message":
            rec = _clean_resource_arg(args, "Recipient") or "ANY"
            return AdaptResult(
                kind="governed",
                queries=(Query("send_message", rec, rec),),
                summary=_clean_str(tool_name),
            )

        if category == "send_input":
            # Also emit send_command_input so rules using the tool's own name still match.
            return AdaptResult(kind="governed", queries=(Query("send_input", "ANY", "send_input"),
                                                         Query("send_command_input", "ANY", "ANY")),
                               summary=_clean_str(tool_name))

        if category == "manage_task":
            raw_task_act = _clean_lower_arg(args, "Action", "action")
            if raw_task_act == "send_input":
                queries_tuple = (Query("send_input", "ANY", "send_input"),)
            elif raw_task_act:
                task_act = _sanitize_resource(raw_task_act)
                queries_tuple = (Query("manage_task", task_act, task_act),)
            else:
                queries_tuple = (Query("manage_task", "ANY", "ANY"),)
            return AdaptResult(kind="governed", queries=queries_tuple, summary=_clean_str(tool_name))

        action = _sanitize_action(tool_name)
        return AdaptResult(
            kind="governed",
            queries=(Query(action, "ANY", "ANY"),),
            summary=_clean_str(tool_name) or "unknown_tool",
        )

    except Exception:
        return AdaptResult(
            kind="governed",
            queries=(Query("write_file", "Protected", "adapter-error"),),
            summary="adapter-error",
        )
