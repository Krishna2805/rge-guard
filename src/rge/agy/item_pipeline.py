"""Does a PowerShell pipeline write or delete exactly the files a `Get-ChildItem` before it listed?

Only pipelines matching the grammar below count; anything else (an unknown command, variable, changed name, or
parent folder) returns None so the caller treats the whole listed folder as the target.
"""

from __future__ import annotations

import re

__all__ = ["items_reach_a_writer"]

_MAX_TEXT = 4_000  # a longer pipeline is not looked at

_LIT, _SAY = "\x01", "\x02"  # stand for a quoted text without variables, and one that only names the item
_QUOTED = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"")
_NAMES_ITEM = re.compile(r"\"(?:[^\"`$]|\$(?:_|psitem)(?![\w.\[(:])|\$\(\s*\$(?:_|psitem)(?:\.\w+)?\s*\))*\"", re.I)

_IT = r"\$(?:_|psitem)(?!\w)"
_END = r"(?![\w.\[(:])"
_PATH = rf"{_IT}\.(?:fullname|pspath){_END}"
_BARE = rf"{_IT}(?:\.name)?{_END}"
_WORD = rf"(?:{_LIT}|[a-z0-9_.*:/\\~][\w.*:/\\~-]*)(?![\w.*:/\\~\x01-])"
_WORDS = rf"{_WORD}(?:\s*,\s*{_WORD})*"
_ARG = rf"(?:-[a-z]\w*(?::\s*(?:\$(?:true|false)|{_WORDS}))?(?![\w:-])|{_WORDS})"
_QUIET = r"(?:\s*[0-9*]?>\s*\$null|\s*\d>&1)*"
_WRITER = (r"(?:remove-item|ri|rm|del|erase|rd|rmdir|set-content|sc|add-content|ac|clear-content|clc|move-item|mi|mv|move|"
           r"copy-item|cpi|cp|copy|rename-item|rni|ren)(?![\w-])")

# A condition: comparisons of the item's own properties, no command and no method that changes something.
_PROPERTY = (rf"{_IT}(?:\.\w+(?!\w)(?!\s*\())*(?:\.(?:startswith|endswith|contains|tolower|toupper)(?=\())?(?![\w.\[])")
_CONDITION = rf"(?:\s*(?:{_PROPERTY}|{_LIT}|\d[\w.]*(?![\w.])|-[a-z]+(?!\w)|\$(?:true|false|null)(?!\w)|[!(),]))*\s*"
_DATE = re.compile(r"\(\s*get-date\s*\)(?:\.date|\.add[a-z]+\(\s*-?\s*[\d.]+\s*\))*(?![\w.(])", re.I)

_NEW_NAME = rf"{_IT}\.(?:name|basename)(?!\w)(?:\s*(?:-[ic]?replace\s*{_LIT}\s*,\s*{_LIT}|\+\s*{_LIT}))*"
_PASS_ON = [re.compile(x, re.I) for x in (
    rf"(?:where-object|where|\?)\s*(?:-filterscript\s*)?\{{{_CONDITION}\}}",
    rf"(?:where-object|where|\?)\s+\w+\s+-[a-z]+\s+{_WORDS}",
    r"(?:sort-object|sort)(?:\s+(?:-(?:property|descending|desc|unique|top|bottom)(?!\w)|\w+(?!\w)(?:\s*,\s*\w+(?!\w))*))*",
    rf"(?:sort-object|sort)\s*\{{{_CONDITION}\}}(?:\s+-(?:descending|desc)(?!\w))?",
    r"(?:select-object|select)(?:\s+(?:-(?:first|last|skip|skiplast|index|unique|wait)(?!\w)|-exp[a-z]*(?:\s+|:\s*)fullname(?!\w)|\d+(?!\w)))*",
    rf"(?:foreach-object|foreach|%)\s*(?:-process\s*)?\{{\s*(?:{_PATH}|{_IT}{_END})\s*;?\s*\}}",
    r"(?:foreach-object|foreach|%)\s+(?:-membername\s+)?fullname",
)]
_LAST = re.compile(rf"{_WRITER}(?:\s+(?:-newname\s*\{{\s*{_NEW_NAME}\s*\}}|{_ARG}))*{_QUIET}", re.I)
_BLOCK = re.compile(r"(?:foreach-object|foreach|%)\s*(?:-process\s*)?\{(.*)\}", re.I | re.S)
_CONTENT = rf"\(?\s*(?:get-content|gc|cat|type)(?:\s+(?:{_PATH}|{_ARG}))+\s*\)?(?:\s*-[ic]?replace\s*{_LIT}\s*,\s*{_LIT})*\s*\|\s*"
_WRITES = re.compile(rf"(?:{_CONTENT}(?=(?:set|add)-content|sc\s|ac\s))?{_WRITER}"
                     rf"(?:\s+(?:{_PATH}|{_BARE}|\(\s*{_NEW_NAME}\s*\)|{_SAY}|{_ARG}))*{_QUIET}(?:\s*\|\s*out-null)?", re.I)
_SAYS = re.compile(rf"(?:write-host|write-output|write-verbose|echo)(?:\s+(?:{_SAY}|{_PROPERTY}|{_ARG}))*", re.I)
_RENAMES = re.compile(r"(?:^|\|)\s*(?:rename-item|rni|ren)(?![\w-])", re.I)
_ITEM_FIRST = re.compile(rf"\s(?:{_PATH}|{_BARE})", re.I)
_PROTECTED_NAME = re.compile(r"claude|agent|docs|settings|hooks|gemini|rge", re.I)


def _names_protected(raw: str) -> bool:
    return bool(_PROTECTED_NAME.search(re.sub(r"['\"]\s*\+\s*['\"]", "", raw)))  # 'CL'+'AUDE.md' is one name


def _mask(text: str) -> str:
    text = re.sub(r"(?i)(\s-exp[a-z]*[\s:]+)(['\"])fullname\2", r"\1fullname", text)

    def one(m: re.Match[str]) -> str:
        s = m.group(0)
        if s[0] == "'" or not re.search(r"[`$]", s):
            return _LIT
        return _SAY if _NAMES_ITEM.fullmatch(s) else s  # any other text with a variable does not match the grammar
    return _DATE.sub(_LIT, _QUOTED.sub(one, text))


def _writes_item(block: str, raw: str) -> str | None:
    """A `ForEach-Object` block: statements that write the item, or only print something."""
    kind = None
    for stmt in re.split(r"\s*;\s*", re.sub(r"\s*\n\s*", ";", re.sub(r"\|\s*\n", "|", block.strip()))):
        if not stmt or _SAYS.fullmatch(stmt):
            continue
        if not _WRITES.fullmatch(stmt) or not _ITEM_FIRST.search(stmt):
            return None
        renames = _RENAMES.search(stmt)
        if renames and _names_protected(raw) or not renames and (_SAY in stmt or re.search(r"\(\s*\$", stmt)):
            return None
        # `$_` is only the file's name in Windows PowerShell, so it means a file in the current folder
        kind = "name" if kind == "name" or re.search(rf"\s{_BARE}", stmt, re.I) else "path"
    return kind


def items_reach_a_writer(rest: list[str]) -> str | None:
    """Inspect pipeline stages after a listing; returns 'path', 'name', or None.

    'path': listed files themselves are written or deleted; 'name': a file of that name in cwd may be; None: unsure.
    """
    if sum(map(len, rest)) > _MAX_TEXT:
        return None
    for k, raw in enumerate(rest):
        stage = _mask(raw.strip())
        if any(p.fullmatch(stage) for p in _PASS_ON):
            continue
        block = _BLOCK.fullmatch(stage)
        if block:
            kind = _writes_item(block.group(1), raw)
        else:
            kind = "path" if _LAST.fullmatch(stage) and not (_RENAMES.search(stage) and _names_protected(raw)) else None
        return kind if all(re.fullmatch(r"(?i)out-null", s.strip()) for s in rest[k + 1:]) else None
    return None
