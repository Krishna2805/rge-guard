"""Claude Code PreToolUse hook.

`entry` dispatches `--mode enforce` (the default for `rge cc install` and `rge cc hook`) to emit deny/ask JSON on
stdout, or log-only mode (silent, exit 0); all modes append one JSON line to ~/.rge/logs/claude-code/<date>.jsonl.
`decide_cc` is the pure decision function, also used by offline replay.
"""

from __future__ import annotations

import itertools
import bisect
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, TextIO

import rge
from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy
from rge.agy.adapter import (
    _DIALECT,
    _HEREDOC_CREATORS,
    _PY_INTERPS,
    _SCAN,
    Query,
    _classify_interpreter,
    _classify_shell,
    _classify_top,
    _exe_basename,
    _expand_path_queries,
    _extract_host,
    _sanitize_action,
    _sanitize_resource,
    _scan_finish,
    _drop_comments,
    _split_statements,
    _strip_runner,
    _subexpressions,
    _tokenize_statement,
    _value_only,
)
from rge.agy.hook import BLOCKED, as_queried, builtin_escalation, in_words, policy_support, script_detail
from rge.agy.paths import PathConfig, _path_cache_scope, antigravity_hook_files, normalize_path
from rge.shared.logfiles import append_record
from rge.shared.models import PolicyQuery, make_default_context

SCHEMA = 1
BUNDLED_POLICY = Path(__file__).with_name("policies") / "cc.agsl"
CMD_MAX = 4096
_WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


@dataclass
class CCDecision:
    decision: str  # allow | deny | force_ask | not_evaluated | error
    rule_id: str | None = None
    queries: tuple[Query, ...] = ()
    coverage: str = "full"
    coverage_reasons: tuple[str, ...] = ()
    policy_source: str = ""
    policy_sha256: str = ""
    error: str = ""
    detail: str = ""  # script findings behind a script_* decision
    what: str = ""  # what was stopped, in words: "git push", "writing docs/a.md"
    shell: str = ""
    project_root: str = ""
    matched: list[str] = field(default_factory=list)


def memory_key(session_root: str) -> str:
    """Claude Code's folder name for a project under ~/.claude/projects: every non-alphanumeric character -> '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", session_root.rstrip("\\/"))


def build_config(session_root: str, home: str, package_dir: str, config_dir: str | None = None) -> PathConfig:
    """``config_dir``: Claude Code's CLAUDE_CONFIG_DIR, a second settings folder next to ~/.claude."""
    h = home.rstrip("\\/")
    dirs: tuple[str, ...] = (os.path.join(h, ".claude"),)
    if config_dir and config_dir not in dirs:
        dirs += (config_dir,)
    return PathConfig(
        workspace_roots=(session_root,),
        claude_dirs=dirs,  # session-root .claude: protected_names
        hook_dirs=antigravity_hook_files(h),
        governance_dirs=(package_dir, os.path.join(h, ".rge")),
        exempt_dirs=tuple(os.path.join(d, "projects", memory_key(session_root), "memory") for d in dirs),
        protected_names=(".claude", ".agents", ".agent"),
        instruction_names=("CLAUDE.md",),  # CLAUDE.md anywhere in the project asks
        home_dir=h,
    )


# Shell constructs not modeled by the classifier (coverage = partial)

_BASH_GAPS = (  # `$(...)`, backticks and heredocs are handled, so they are not listed here
    ("process substitution", re.compile(r"[<>]\(")),
    ("eval", re.compile(r"(?:^|[;&|(\s])eval\s")),
    ("source", re.compile(r"(?:^|[;&|(\s])(?:source|\.)\s+\S")),
    ("decode to shell", re.compile(r"base64\s+(?:-d|--decode)[^|]*\|\s*(?:ba|z|da)?sh\b")),
    ("if/then", re.compile(r"(?:^|[;&\s])then(?:\s|$)")),
    ("for/while loop", re.compile(r"(?:^|[;&\s])do(?:\s|$)")),
    ("line continuation", re.compile(r"\\\r?\n")),
    ("case", re.compile(r"(?:^|[;&\s])case\s.+\sin(?:\s|$)")),
    ("here-string", re.compile(r"<<<")),
    ("pipe into a shell", re.compile(r"\|\s*(?:\S*/)?(?:ba|z|da)?sh\b(?!\s+\S*\.z?sh)")),  # .zsh too
    ("subshell or group", re.compile(r"(?:^|[;&|\n])\s*[({](?!\()")),
    # only when the heredoc feeds code (its body is classified against the cwd before the cd)
    ("heredoc after cd", re.compile(
        r"(?:^|[;&|\s])(?:cd|pushd)\s[^\n]*\b(?:python\d?(?:\.\d+)?|py|node|bash|sh|zsh|dash)\b[^\n]*<<")),
)
_PS_GAPS = (
    ("invoke-expression", re.compile(r"(?i)\b(?:invoke-expression|iex)\b")),
    ("dot-source", re.compile(r"(?:^|[;&|\s])\.\s+\S+\.ps1", re.I)),
)


_FORCE_REDIRECT = re.compile(r"(\\*)>(&?)\|")


def _mask_force_redirects(cmd: str) -> str:
    """Replace `|` in `>|` / `>&|` after an even number of backslashes so it is not read as a pipe."""
    return _FORCE_REDIRECT.sub(
        lambda m: m.group(0)[:-1] + " " if len(m.group(1)) % 2 == 0 else m.group(0), cmd)


def _gaps(cmd: str, bash: bool) -> list[str]:
    text = _mask_force_redirects(cmd) if bash else cmd
    return [name for name, rx in (_BASH_GAPS if bash else _PS_GAPS) if rx.search(text)]


_HEREDOC = re.compile(r"(?<!<)<<(?!<)(-?)\s*(\\?)(['\"]?)([A-Za-z0-9_][\w.-]*)\3")  # allows <<'123' too


class _Open:
    """What is open in a bash text that is read piece by piece: `"`, `'`, `(` and `$(`, innermost last, each with the
    offset where it opened. ``sure`` turns false at anything this does not read (backticks, `${...}`, `$((`, `$'`)."""

    def __init__(self) -> None:
        self._parts: list[str] = []
        self._size = 0
        self._last = "\n"
        self.stack: list[tuple[str, int]] = []
        self.sure = True
        self._skip = False  # the next character is escaped
        self._comment = False

    @property
    def text(self) -> str:
        return "".join(self._parts)

    def feed(self, piece: str) -> None:
        """``piece`` ends at a `<<` or a line end, so nothing read here is cut in two."""
        base, text, stack, i = self._size, piece, self.stack, 0
        while i < len(text):
            c, top = text[i], stack[-1][0] if stack else ""
            if self._comment:
                self._comment = c != "\n"
            elif self._skip:
                self._skip = False
            elif top == "'":
                if c == "'":
                    stack.pop()
            elif c == "\\":
                self._skip = True
            elif c == '"':
                if top == '"':
                    stack.pop()
                else:
                    stack.append(('"', base + i))
            elif c == "$" and text[i + 1 : i + 2] in ("(", "{", "'"):
                self.sure = self.sure and text[i + 1] == "(" and text[i + 2 : i + 3] != "("
                if text[i + 1] == "(":
                    stack.append(("$(", base + i))
                    i += 1
            elif c == "`":
                self.sure = False
            elif top != '"':
                if c == "'":
                    stack.append(("'", base + i))
                elif c == "(":
                    stack.append(("(", base + i))
                elif c == ")":
                    if stack:
                        stack.pop()
                    else:
                        self.sure = False
                elif c == "#" and (text[i - 1] if i else self._last) in " \t\n;&|(":
                    self._comment = True
            i += 1
        if piece:
            self._parts.append(piece)
            self._size += len(piece)
            self._last = piece[-1]


_SHADOWS = re.compile(r"\(\s*\)|\b(?:alias|function)\b")


def _message_option(head: str) -> bool:
    """`head` ends in an option of git or gh whose value is only text: `git commit -m`, `gh pr create --body`."""
    if head[-1:] not in (" ", "\t", "=") or _SHADOWS.search(head):
        return False
    token = _DIALECT.set("bash")
    try:
        stmts = _split_statements(head)
    finally:
        _DIALECT.reset(token)
    toks = _tokenize_statement(stmts[-1][0]) if stmts else []
    if len(toks) < 3 or not head.rstrip().endswith(toks[-1]):
        return False
    opt = toks[-1].rstrip("=")
    if toks[0] == "gh":
        return toks[1] in ("pr", "issue", "release") and opt in ("--body", "-b", "--title", "-t", "--notes", "-n")
    if toks[0] != "git":
        return False
    k = 1
    while k < len(toks) and toks[k] in ("-C", "--no-pager"):  # no `-c`: it can define an alias that runs its text
        k += 2 if toks[k] == "-C" else 1
    return k < len(toks) - 1 and toks[k] in ("commit", "tag", "merge", "notes") and (
        opt == "--message" or re.fullmatch(r"-[a-zA-Z]*m", opt) is not None)


def _split_heredocs(cmd: str) -> tuple[str, list[tuple[str, str, bool]]]:
    """Strip bash heredoc bodies so stdin text is not classified as commands.

    Returns (stripped command, [(line with `<<`, body, delimiter quoted)]). Unterminated heredocs run to EOF.
    """
    return _read_heredocs(cmd, False)[:2]


_NESTED_MAX = 16  # heredocs inside `"$(...)"` read in one command


def _read_heredocs(cmd: str, nested: bool = True) -> tuple[str, list[tuple[str, str, bool]], bool]:
    """As `_split_heredocs`, also finding heredocs inside `"$(...)"` (e.g. commit messages).

    The third return value is True when any body is not solely a git/gh message, so the caller also runs plain split.
    """
    lines: list[str] = cmd.split("\n")
    out: list[str] = []
    docs: list[tuple[str, str, bool]] = []
    more = False
    inner = 0
    state = _Open() if nested and re.search(r'"[^"]*\$\(', cmd) else None
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        fed = 0
        for n_m, m in enumerate(_HEREDOC.finditer(line)):
            if n_m >= 64:  # cost bound: 64 heredocs on one line is not a real command
                break
            before = line[: m.start()]
            start = before
            if state is not None:
                state.feed(line[fed : m.start()])
                fed = m.start()
            kinds = [k for k, _ in state.stack] if state is not None else []
            in_line, code = _in_quote_or_comment(line, m.start()), False
            if in_line or before.count("((") > before.count("))") or (
                    state is not None and state.sure and '"' in kinds):  # the quote was opened on an earlier line
                # `<<` in quotes, a comment or arithmetic (`$((1<<2))`) is not a heredoc, except in `"$(cat <<EOF`
                if state is None or kinds[-1:] not in (["$("], ["("]) or '"' not in kinds or state._comment:
                    continue
                inner += 1
                if inner > _NESTED_MAX:  # cap nested lookups; fall back to plain split
                    more = True
                    continue
                word = m.group(4)
                end = next((j for j in range(i, len(lines)) if (
                    lines[j].lstrip("\t") if m.group(1) == "-" else lines[j]).rstrip("\r") == word), None)
                if end is None:
                    continue
                start = state.text[max(o for k, o in state.stack if k == "$(") + 2 :]
                text_only = (
                    state.sure and kinds == ['"', "$("] and start.strip() == "cat" and not line[m.end():].strip()
                    and not any(x.strip().startswith(word) for x in lines[i:end])  # bash ends some bodies at `EOF )`
                    and "\n".join(lines[end + 1 : end + 3]).lstrip().startswith(')"')
                    and _message_option(state.text[: state.stack[0][1]]))
                more, code = more or not text_only, not text_only and not in_line
            word, tabs = m.group(4), m.group(1) == "-"
            quoted = bool(m.group(2) or m.group(3))
            body: list[str] = []
            while i < len(lines):
                ln = lines[i]
                i += 1
                if (ln.lstrip("\t") if tabs else ln).rstrip("\r") == word:
                    break
                body.append(ln)
            docs.append((start + " " + line[m.end():], "\n".join(body), quoted))
            if code:  # `bash -c "$(` with the `cat <<EOF` on the next line: read as commands, as on one line
                docs.append(("bash", "\n".join(body), True))
        if state is not None:
            state.feed(line[fed:] + "\n")
    return "\n".join(out), docs, more


_DELIMITER = re.compile(r"(?<!<)<<(?!<)-?[ \t]*((?:\\.|'[^'\n]*'|\"[^\"\n]*\"|[^\s;&|<>()'\"\\])+)")
_CLOSES = re.compile(r"[^\S\n]*(?:\n\s*)?(?:;;\s*esac\s*)?\)+\"?")


def _after_messages(cmd: str, seen: str) -> list[str]:
    """A second look at what follows a heredoc inside `$(...)`, for the quotes and delimiters `_read_heredocs` does not
    follow: the statements after the line that ends the body, when the reading ``seen`` has not found them."""
    if "<<" not in cmd or not re.search(r"\$\(", cmd):
        return []
    token = _DIALECT.set("bash")
    try:
        return _statements_after(cmd, seen)
    finally:
        _DIALECT.reset(token)


def _statements_after(cmd: str, seen: str) -> list[str]:
    words = tuple(dict.fromkeys(re.sub(r"\\(.)|['\"]", r"\1", m.group(1)) for m in itertools.islice(_DELIMITER.finditer(cmd), 5_000)))
    words = tuple(w for w in words if w)
    if not words:
        return []
    known = {s.strip() for s, _ in _split_statements(seen)}
    lines = cmd.split("\n")
    starts = list(itertools.accumulate((len(x) + 1 for x in lines), initial=0))
    ends: list[tuple[int, re.Match[str]]] = []  # lines that may end a body inside `$(...)`
    for k, line in enumerate(lines):
        text = line.lstrip("\t")
        if text.startswith(words):
            at = starts[k] + len(line) - len(text)
            ends += [(k, m) for m in (_CLOSES.match(cmd, at + len(w)) for w in words if text.startswith(w)) if m][:1]
    stops = sorted({k for k, x in enumerate(lines) if "<<" in x} | {k for k, _ in ends})
    out: list[str] = []
    for k, m in ends:  # each one is read up to the next line of this kind, so no text is read twice
        here = bisect.bisect_right(starts, m.end()) - 1
        stop = next((n for n in stops[bisect.bisect_right(stops, max(k, here - 1)):]), len(lines) - 1)
        line_end = cmd.find("\n", m.end()) % (len(cmd) + 1)
        quote = -1 if m.group(0).endswith('"') else cmd.find('"', m.end(), line_end)
        for begin in (m.end(), quote + 1) if quote >= 0 else (m.end(),):  # `EOF\n) more"`: the quote closes later
            tail = cmd[begin : starts[stop + 1]]
            if not tail.strip():
                continue
            seps: list[str] = []
            stmts = _split_statements(tail, seps)
            own = bool(re.match(r"\s*(?:\n|;|&&|\|)", tail))  # else the first one belongs to the message's own command
            rest = [(sep if n else "", s) for n, ((s, _), sep) in enumerate(zip(stmts, seps)) if n or own]
            if any(s.strip() and s.strip() not in known for _, s in rest):
                text = "".join(f"{sep or ';'} {s} " for sep, s in rest).lstrip("; |&")
                piped = re.match(r"[^;&|\n]*\|(?!\|)", tail)
                out.append("cat | " + text if piped else text)
    return list(dict.fromkeys(out))


_AFTER_MAX = 24  # texts after heredoc messages read a second time; with more the call asks


_CAT_REDIRECT = re.compile(r"^>\|?$|^>\|?[^>&|]")


def _heredoc_creators(cmd: str) -> dict[str, str]:
    """Map plain literal heredoc creator statements to their bodies.

    Matches single-heredoc terminated `cat > f <<'EOF'` / `cat <<'EOF' > f` / `tee f [> /dev/null] <<'EOF'` (not
    `<<-`, not in a pipeline; unquoted delimiters only when the body has no `$`, backtick, or backslash).
    """
    out: dict[str, str] = {}
    lines = cmd.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        found = []
        for n_m, m in enumerate(_HEREDOC.finditer(line)):
            if n_m >= 64:
                break
            before = line[: m.start()]
            if _in_quote_or_comment(line, m.start()) or before.count("((") > before.count("))"):
                continue
            word, tabs = m.group(4), m.group(1) == "-"
            body: list[str] = []
            done = False
            while i < len(lines):
                ln = lines[i]
                i += 1
                if (ln.lstrip("\t") if tabs else ln).rstrip("\r") == word:
                    done = True
                    break
                body.append(ln)
            found.append((m, "\n".join(body), bool(m.group(2) or m.group(3)), tabs, done))
        if len(found) != 1:
            continue
        m, body, quoted, tabs, done = found[0]
        if tabs or not done or (not quoted and re.search(r"[$`\\]", body)):
            continue
        dtok = _DIALECT.set("bash")
        try:
            seps: list[str] = []
            stmts = _split_statements(_drop_comments(line, "bash")[0], seps)  # as the classifier splits it
        finally:
            _DIALECT.reset(dtok)
        for k, (stmt, piped) in enumerate(stmts):
            if m.group(0) not in stmt:
                continue
            if piped or (k + 1 < len(seps) and seps[k + 1] == "|"):
                break
            raw_toks = _tokenize_statement(stmt)
            toks = []
            drop_next = False
            for t in raw_toks:
                if drop_next:  # `<< 'EOF'` with a space is two tokens
                    drop_next = False
                    continue
                if t == "<<" or t == "<<-":
                    drop_next = True
                    continue
                if t != m.group(0) and not t.startswith("<<"):
                    toks.append(t)
            if not toks:
                break
            verb = toks[0]
            rest = toks[1:]
            targets: list[str] = []
            other: list[str] = []
            j = 0
            while j < len(rest):
                t = rest[j]
                if _CAT_REDIRECT.match(t):
                    if t.rstrip("|") == ">":
                        if j + 1 >= len(rest):
                            other.append(t)
                            break
                        targets.append(rest[j + 1])
                        j += 2
                        continue
                    targets.append(t.lstrip(">").lstrip("|"))
                else:
                    other.append(t)
                j += 1
            if verb == "cat" and not other and len(targets) == 1:
                out[stmt.strip()] = body
            elif verb == "tee" and len(other) == 1 and not other[0].startswith("-") and \
                    all(t == "/dev/null" for t in targets):
                out[stmt.strip()] = body
            break
    return out


def _in_quote_or_comment(line: str, pos: int) -> bool:
    q = None
    k = 0
    while k < pos:
        c = line[k]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"':
                k += 1
        elif c in "'\"":
            q = c
        elif c == "\\":
            k += 1
        elif c == "#" and (k == 0 or line[k - 1] in " \t;&|"):
            return True
        k += 1
    return q is not None


_CD_BEFORE = re.compile(r"(?:^|[;&|\s])(?:cd|pushd)\s")


def _heredoc_queries(
    docs: list[tuple[str, str, bool]], cwd: str, config: PathConfig, cmd_text: str = ""
) -> tuple[list[Query], list[str]]:
    """A heredoc fed to an interpreter is code: Python/Node bodies get the inline analysis, bash/sh bodies the
    shell classifier (and gap check). Other commands (`cat > f <<EOF`) only read it; their redirects stay on the
    command line. An unquoted delimiter expands `$(...)` and backticks in any body before the command runs."""
    qs: list[Query] = []
    gaps: list[str] = []
    for line, body, quoted in docs:
        if not body.strip():
            continue
        if not quoted:  # quotes are literal in a body, so `'$(cmd)'` still runs; `\$` and `\`` do not
            text = body.replace("#", "_").replace("\\\\", "  ").replace("\\$", "  ").replace("\\`", "  ")
            for inner in dict.fromkeys(_subexpressions(text, True) + _subexpressions(text.replace("'", " "), True)):
                if not _value_only(inner):
                    qs.extend(_classify_shell(inner, cwd, config, 1, True))
                    if _CD_BEFORE.search(cmd_text):  # classified against the folder before the cd
                        gaps.append("heredoc after cd")
        # the statement holding the heredoc and any statements it pipes into all see the body
        for stmt, _piped in _split_statements(line):
            tokens = [t for t in _tokenize_statement(stmt) if not re.match(r"^\d?[<>]{1,2}", t)]
            while tokens:  # FOO=1 env -i BAR=2 nohup python <<EOF
                if re.match(r"^[A-Za-z_]\w*=", tokens[0]):
                    tokens = tokens[1:]
                elif _exe_basename(tokens[0]) in ("env", "exec", "nohup", "time", "command"):
                    tokens = tokens[1:]
                    while tokens and tokens[0].startswith("-"):
                        tokens = tokens[1:]
                else:
                    break
            tokens = _strip_runner(tokens) if tokens else tokens  # uv run python <<EOF
            if not tokens:
                continue
            verb = _exe_basename(tokens[0])
            if verb in _PY_INTERPS or verb == "node":
                tks = tokens if "-" in tokens else [*tokens, "-"]
                qs.extend(_classify_interpreter(tks, stmt, cwd, config, True, 1, body))
            elif verb in ("bash", "sh", "zsh", "dash"):
                qs.extend(_classify_shell(body, cwd, config, 1, True))
                gaps.extend(_gaps(body, True))
    return qs, gaps


# Tool mapping


def _host_path(p: str) -> str:
    """On Windows, map Git Bash paths (`/c/x`) to `C:/x` for Claude Code file tools."""
    return f"{p[1]}:/{p[3:]}" if re.match(r"/[A-Za-z](?:/|$)", p) else p


def cc_queries(payload: dict[str, Any], config: PathConfig, session_root: str) -> tuple[list[Query], list[str], str]:
    """Return (queries, coverage reasons, shell dialect) for one Claude Code PreToolUse payload."""
    tool = payload.get("tool_name")
    ti = payload.get("tool_input")
    if not isinstance(tool, str) or not tool or not isinstance(ti, dict):
        raise ValueError("missing tool_name or tool_input")
    cwd = payload["cwd"].strip() if isinstance(payload.get("cwd"), str) and payload["cwd"].strip() else session_root

    if tool in ("Bash", "PowerShell", "Monitor"):  # Monitor runs its command in Bash
        bash = tool != "PowerShell"
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            return [Query("run_command", "ANY", "ANY")], ["no command"], "bash" if bash else "powershell"
        from rge.agy.script_scan import Budget

        scan_state: dict[str, Any] = {"budget": Budget(), "written": [], "command": cmd}
        token = _SCAN.set(scan_state)
        gap_text = cmd
        body_gaps: list[str] = []
        try:
            if bash:
                stripped, docs, more = _read_heredocs(cmd)
                gap_text = stripped
                readings = [(stripped, docs)] + ([_split_heredocs(cmd)] if more else [])
                ctok = _HEREDOC_CREATORS.set(_heredoc_creators(cmd))
                qs = []
                try:
                    for text, bodies in readings:
                        hq, hg = _heredoc_queries(bodies, cwd, config, text)
                        qs += _classify_shell(text, cwd, config, 0, bash) + hq
                        body_gaps += hg
                    again = _after_messages(cmd, stripped)
                    if len(again) > _AFTER_MAX:  # the last ones: what follows the real end of the message
                        qs.append(Query("script_uninspected", "ANY", "too many heredocs to check"))
                    for text in again[-_AFTER_MAX:]:
                        qs += _classify_shell(text, cwd, config, 0, bash)
                finally:
                    _HEREDOC_CREATORS.reset(ctok)
            else:
                qs = _classify_top(cmd, cwd, config, bash)
            qs += _scan_finish(scan_state)
        finally:
            _SCAN.reset(token)
        reasons = list(dict.fromkeys(_gaps(gap_text, bash) + body_gaps))
        return list(dict.fromkeys([*qs, Query("run_command", "ANY", "ANY")])), reasons, "bash" if bash else "powershell"

    if tool in _WRITE_TOOLS:
        p = ti.get(_WRITE_TOOLS[tool])
        if not isinstance(p, str) or not p.strip():
            return [Query("write_file", "Protected", "unresolvable")], [], ""
        return _expand_path_queries("write_file", _host_path(p.strip()), cwd, config), [], ""
    if tool == "Read":
        p = ti.get("file_path")
        if not isinstance(p, str) or not p.strip():
            return [Query("read_file", "Protected", "unresolvable")], [], ""
        return _expand_path_queries("read_file", _host_path(p.strip()), cwd, config), [], ""
    if tool in ("Glob", "Grep"):
        p = ti.get("path")
        p = p if isinstance(p, str) and p.strip() else cwd
        return _expand_path_queries("read_file", _host_path(p.strip()), cwd, config), [], ""
    if tool == "WebFetch":
        return [Query("read_url_content", _extract_host(ti.get("url")), "url")], [], ""
    if tool == "WebSearch":
        return [Query("search_web", "ANY", "ANY")], [], ""
    if tool in ("Agent", "Task"):
        sub = ti.get("subagent_type")
        res = _sanitize_resource(sub) if isinstance(sub, str) and sub.strip() else "ANY"
        return [Query("invoke_subagent", res, res)], [], ""
    if tool.startswith("mcp__"):
        parts = tool[5:].split("__", 1)
        res = _sanitize_resource(".".join(p for p in parts if p)) or "ANY"
        return [Query("mcp_call", res, res)], [], ""
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", tool)
    return [Query(_sanitize_action(snake), "ANY", "ANY")], ["unknown tool"], ""


def _project_root(payload: dict[str, Any], session_root: str) -> str:
    """Nearest folder under the session root holding .git or .claude, from the target (else cwd); logged only."""
    ti = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    start = ti.get("file_path") or ti.get("notebook_path") or payload.get("cwd") or session_root
    root_n = normalize_path(session_root, None, session_root).rstrip("/")
    cur = normalize_path(_host_path(str(start)), payload.get("cwd") if isinstance(payload.get("cwd"), str) else None, session_root)
    while cur and cur.startswith(root_n + "/") and len(cur) > len(root_n):
        if os.path.isdir(os.path.join(cur, ".git")) or os.path.isdir(os.path.join(cur, ".claude")):
            return cur
        cur = cur.rsplit("/", 1)[0]
    return root_n


def _load_policy(session_root: str, policy_text: str | None) -> tuple[str, str]:
    if policy_text is not None:
        return policy_text, "given"
    p = Path(session_root) / ".claude" / "rge.agsl"
    if p.is_file():
        return p.read_text(encoding="utf-8-sig"), str(p)
    return BUNDLED_POLICY.read_text(encoding="utf-8"), "bundled"


def decide_cc(
    payload: Any,
    *,
    session_root: str,
    home: str,
    package_dir: str,
    now: datetime,
    policy_text: str | None = None,
    config_dir: str | None = None,
) -> CCDecision:
    """Pure counterfactual decision for one Claude Code tool call. Never raises."""
    try:
        text, source = _load_policy(session_root, policy_text)
    except Exception as exc:
        return CCDecision("not_evaluated", error=f"policy unreadable: {exc.__class__.__name__}")
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        rules = as_queried(parse_policy(text))
        support = policy_support(rules)
        if not support.ok:
            raise ValueError(support.errors[0])
    except Exception as exc:  # an existing but invalid policy is a configuration error, never a silent fallback
        return CCDecision("not_evaluated", policy_source=source, policy_sha256=sha, error=f"invalid policy: {exc}"[:300])
    if not isinstance(payload, dict):
        return CCDecision("error", policy_source=source, policy_sha256=sha, error="payload is not a JSON object")
    try:
        with _path_cache_scope():
            config = build_config(session_root, home, package_dir, config_dir)
            queries, reasons, shell = cc_queries(payload, config, session_root)
            proj = _project_root(payload, session_root)
    except Exception as exc:
        return CCDecision("error", policy_source=source, policy_sha256=sha, error=f"{exc.__class__.__name__}: {exc}"[:300])

    engine = PolicyEngine(rules=rules, default_decision="allow")
    prio = {"deny": 2, "escalate": 1, "allow": 0}
    best, best_p, matched, best_q = None, -1, [], None
    for q in queries:
        ctx = make_default_context(timestamp=now, approval_state={}, action_counts={}, risk_score=0.0)
        d = engine.check(PolicyQuery(agent_id="ClaudeCodeAgent", action=q.action, resource=q.resource, context=ctx))
        builtin = builtin_escalation(q.action, q.resource) if d.decision == "allow" and not d.policy_ids else None
        if builtin:
            d = SimpleNamespace(decision="escalate", policy_ids=[builtin], message="built-in default")
        if d.policy_ids:
            matched.append(f"{d.decision}:{','.join(d.policy_ids)}:{q.action}:{q.resource}")
        if prio.get(d.decision, 0) > best_p:
            best, best_p, best_q = d, prio.get(d.decision, 0), q
    decision = {"deny": "deny", "escalate": "force_ask"}.get(best.decision if best else "allow", "allow")
    rule = ", ".join(best.policy_ids) if best is not None and best.policy_ids and decision != "allow" else None
    detail = script_detail(queries, best_q) if decision != "allow" and best_q is not None else ""
    return CCDecision(decision, rule, tuple(queries), "partial" if reasons else "full", tuple(reasons), source, sha,
                      detail=detail, shell=shell, project_root=proj, matched=matched,
                      what=in_words(queries, best_q) if decision != "allow" and best_q is not None else "")


# Logging, redaction, and hook entry

_SECRET_RES = (
    re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)[^\s'\"]+"),
    re.compile(r"(?i)\b(gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{12,})"),
    re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\w*\s*[=:]\s*['\"]?)[^\s'\";&|]+"),
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]*:)[^@\s/]+(?=@)"),  # URL userinfo password
)
# Query resources replace `=` and `:` with `_`, so key_secret also redacts the value.
_RESOURCE_SECRET = re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[_=:-]+)[^_/\s'\"]+")


def _redact(s: str) -> str:
    for rx in _SECRET_RES:
        s = rx.sub(lambda m: (m.group(1) if m.lastindex and m.re.groups >= 1 and m.group(0) != m.group(1) else "") + "[REDACTED]", s)
    return s


def _redact_tree(x: Any) -> Any:
    """Redact secrets across all strings in a log record."""
    if isinstance(x, str):
        return _redact(x)
    if isinstance(x, dict):
        return {k: _redact_tree(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_redact_tree(v) for v in x]
    return x


def _target_summary(payload: dict[str, Any]) -> dict[str, Any]:
    ti = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    out: dict[str, Any] = {}
    for k in ("file_path", "notebook_path", "path", "url", "pattern", "subagent_type"):
        if isinstance(ti.get(k), str):
            out[k] = _redact(ti[k])[:CMD_MAX]
    cmd = ti.get("command")
    if isinstance(cmd, str):
        if payload.get("tool_name") in ("Bash", "Monitor"):  # heredoc bodies are file contents, not logged
            stripped, docs, _ = _read_heredocs(cmd)
            if docs:
                cmd = stripped + f"\n[{len(docs)} heredoc bod{'y' if len(docs) == 1 else 'ies'} omitted]"
        out["command"] = _redact(cmd)[:CMD_MAX]
        out["command_truncated"] = len(cmd) > CMD_MAX
    return out


def _append_log(log_dir: str, rec: dict[str, Any], now: datetime, prune: bool = False) -> None:
    append_record(log_dir, rec, now, prune=prune)


def entry(argv: list[str]) -> None:
    """Entry for the registered hook command (see rge.cc.install.BOOTSTRAP); ignores unknown args for forward compat.

    `--mode enforce` (written by `rge cc install`) answers deny/ask; any other mode is log-only (silent, exit 0).
    """
    import sys

    mode = "log-only"
    for i, a in enumerate(argv[:-1]):
        if a == "--mode" and argv[i + 1] == "enforce":
            mode = "enforce"
    main(sys.stdin, sys.stdout, sys.stderr, mode=mode)


def _answer(decision: str, reason: str) -> str:
    """A PreToolUse answer: exit 0 with this JSON on stdout (Claude Code hooks: hookSpecificOutput)."""
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                              "permissionDecisionReason": reason[:1000]}})


# Claude Code's protected paths (its documentation, "Protected paths"). In these modes it runs a call that writes to one
# without showing a hook's question (anthropics/claude-code issue 103994, seen with 2.1.358); a deny holds.
_UNASKED_MODES = ("bypassPermissions", "plan")
_UNASKED_PATH = re.compile(
    r"(?<![\w.~-])(?:\.(?:git|vscode|idea|husky|cargo|devcontainer(?:\.json)?|yarn|mvn)(?![\w.-])|\.claude(?![\w.-])(?![\\/]+worktrees[\\/])"
    r"|\.config[\\/]git(?![\w.-])|\.(?:gitconfig|gitmodules|bash(?:rc|_\w+)|z(?:shrc|profile|shenv|login|logout)|profile|envrc|npmrc"
    r"|yarnrc|pnp\.|pnpmfile\.|bunfig\.|bazel(?:rc|version|iskrc)|pre-commit-config\.|lefthook\.|ripgreprc|mcp\.json|claude\.json)"
    r"|(?:bunfig\.toml|lefthook\.ya?ml|(?:gradle|maven)-wrapper\.properties|pyrightconfig\.json|remote-settings\.json)(?!\w))", re.I)


def _is_unasked(payload: Any) -> bool:
    """Would Claude Code run this call without showing the question RGE wants to ask?"""
    if not isinstance(payload, dict) or payload.get("permission_mode") not in _UNASKED_MODES:
        return False
    ti = payload.get("tool_input")
    texts = [ti.get(k) for k in ("file_path", "notebook_path", "path", "command")] if isinstance(ti, dict) else []
    texts.append(payload.get("cwd"))  # `echo x > SKILL.md` in .claude/skills/x
    return any(isinstance(t, str) and _UNASKED_PATH.search(t) for t in texts)


def _enforce_answer(rec: dict[str, Any], unasked: bool = False) -> tuple[str, str | None]:
    """(emitted, JSON or None) for a log record: deny blocks, force_ask asks, a call that could not be checked
    asks; allow stays silent so Claude Code's own permission flow continues. ``unasked``: a question would not be shown."""
    if unasked and rec.get("decision") in ("force_ask", "error", "not_evaluated"):
        why = f"[{rec.get('rule_id')}]: {rec.get('detail') or _redact(rec.get('what') or '')}" if rec.get("rule_id") else "(it could not check this call)"
        return "deny", _answer("deny", f"RGE wants to ask the user {why}. In this permission mode Claude Code does not show the question when a call "
                               "touches .claude, .git or another of its protected paths, so RGE blocks it. Run other steps as their own call; "
                               "the user can make this change, or switch the permission mode.")
    dec, rule, detail = rec.get("decision"), rec.get("rule_id") or "", rec.get("detail") or _redact(rec.get("what") or "")
    if dec == "deny":
        why = f"RGE POLICY BLOCK [{rule}]" + (f": {detail}" if detail else "")
        return "deny", _answer("deny", f"{why}. {BLOCKED} (`rge cc rules`).")
    if dec == "force_ask":
        return "ask", _answer("ask", f"RGE approval required [{rule}]" + (f": {detail}" if detail else ""))
    if dec in ("error", "not_evaluated"):
        return "ask", _answer("ask", "RGE could not check this call (" + str(rec.get("error") or dec)[:200] +
                              "); approve only if you expected it.")
    return "none", None


def main(
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    *,
    environ: dict[str, str] | None = None,
    home: str | None = None,
    log_dir: str | None = None,
    now: datetime | None = None,
    origin: str = "live",
    mode: str = "log-only",
) -> int:
    """Read one payload and log the decision; return 0.

    In log-only mode (default for direct calls) writes nothing to stdout; in enforce mode emits deny/ask JSON on
    stdout (allow stays silent) and asks if anything fails before answering.
    """
    t0 = time.perf_counter()
    enforce = mode == "enforce"
    answered = [False]
    try:
        env = dict(os.environ) if environ is None else environ
        home = home or os.path.expanduser("~")
        prune = log_dir is None  # only prune RGE's own folder, never a caller-supplied log_dir
        log_dir = log_dir or os.path.join(home, ".rge", "logs", "claude-code")
        now = now or datetime.now().astimezone()  # local time: rule times and log files follow the user's clock
        rec: dict[str, Any] = {"schema": SCHEMA, "origin": origin, "time": now.isoformat(), "rge": getattr(rge, "__version__", "")}
        try:
            payload: Any = json.loads(stdin.read())
        except Exception as exc:
            payload = None
            rec.update(decision="error", error=f"bad JSON: {exc.__class__.__name__}")
        if isinstance(payload, dict):
            cwd_s = payload.get("cwd").strip() if isinstance(payload.get("cwd"), str) else ""
            session_root = (env.get("CLAUDE_PROJECT_DIR") or "").strip() or cwd_s or os.getcwd()
            pkg = str(Path(rge.__file__).resolve().parent)
            d = decide_cc(payload, session_root=session_root, home=home, package_dir=pkg, now=now,
                          config_dir=(env.get("CLAUDE_CONFIG_DIR") or "").strip() or None)
            rec.update(
                session_id=payload.get("session_id"), tool_use_id=payload.get("tool_use_id"),
                agent_id=payload.get("agent_id"), permission_mode=payload.get("permission_mode"),
                tool_name=payload.get("tool_name"), cwd=payload.get("cwd"), session_root=session_root,
                session_root_source="CLAUDE_PROJECT_DIR" if env.get("CLAUDE_PROJECT_DIR") else "cwd",
                project_root=d.project_root, shell=d.shell, target=_target_summary(payload),
                decision=d.decision, rule_id=d.rule_id, what=d.what, detail=_RESOURCE_SECRET.sub(r"\1[REDACTED]", _redact(d.detail)), matched=[_RESOURCE_SECRET.sub(r"\1[REDACTED]", _redact(m)) for m in d.matched],
                queries=[[q.action, _RESOURCE_SECRET.sub(r"\1[REDACTED]", _redact(q.resource))] for q in d.queries][:50],
                coverage=d.coverage, coverage_reasons=list(d.coverage_reasons),
                policy_source=d.policy_source, policy_sha256=d.policy_sha256, error=d.error,
            )
        elif "decision" not in rec:
            rec.update(decision="error", error="payload is not a JSON object")
        rec["mode"] = "enforce" if enforce else "log-only"
        rec["emitted"] = "none"
        if enforce:
            emitted, answer = _enforce_answer(rec, _is_unasked(payload))
            rec["emitted"] = emitted
            if answer is not None:
                try:
                    stdout.write(answer)
                    stdout.flush()
                except BaseException:
                    pass
            answered[0] = True
        rec["duration_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        try:
            _append_log(log_dir, _redact_tree(rec), now, prune)
        except BaseException:
            pass  # a failed log write must never reach Claude Code
    except BaseException:  # catch SystemExit and KeyboardInterrupt so enforce mode always answers
        if enforce and not answered[0]:
            try:
                stdout.write(_answer("ask", "RGE could not check this call (internal error); approve only if you "
                                            "expected it."))
            except BaseException:
                pass
    return 0
