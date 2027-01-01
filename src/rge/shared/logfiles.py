"""Dated JSONL log files: append safely and prune old logs.

Writes to ~/.rge/logs/<host>/<local YYYY-MM-DD>.jsonl, splitting into <date>.N.jsonl at LOG_MAX_BYTES.
Creating a host's first file of the day prunes files older than KEEP_DAYS within AUTO_BUDGET_S.
Refuses symlinks, junctions, hard-linked files, and redirected parent directories on prune.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

__all__ = ["AUTO_BUDGET_S", "HOSTS", "KEEP_DAYS", "LOG_MAX_BYTES", "LOG_NAME", "PruneResult", "append_record",
           "host_dir", "log_date", "log_day", "prune_folder"]

LOG_MAX_BYTES = 10 * 1024 * 1024
KEEP_DAYS = 7  # today and the six days before it
AUTO_BUDGET_S = 0.5  # best effort: checked during the scan and before each removal
HOSTS = ("claude-code", "antigravity")
LOG_NAME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:\.([1-9][0-9]*))?\.jsonl")
# Reparse points that redirect (symlink, junction); non-redirecting tags (cloud files, dedup) are allowed.
_LINK_TAGS = (getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003))
_POSIX_FLAGS = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)


def _write_line(path: str, data: bytes, *, new: bool) -> None:
    """Append `data` atomically; if `new` is True, fail with FileExistsError if the file already exists.

    On Windows, uses FILE_APPEND_DATA without FILE_WRITE_DATA so the OS places every write at EOF even with
    concurrent writers (Python's "a" mode seeks then writes, which can drop lines); elsewhere uses O_APPEND.
    """
    if os.name == "nt":
        import _winapi
        import msvcrt

        file_append_data, share_all = 0x0004, 0x1 | 0x2 | 0x4
        create_new, open_always, normal = 1, 4, 0x80
        handle = _winapi.CreateFile(path, file_append_data, share_all, 0, create_new if new else open_always, normal, 0)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY)
        except BaseException:  # close raw handle if wrapping in an fd fails
            _winapi.CloseHandle(handle)
            raise
    else:
        fd = os.open(path, _POSIX_FLAGS | os.O_CREAT | (os.O_EXCL if new else 0), 0o600)
    try:
        written = os.write(fd, data)
        if written != len(data):  # a short write is a failed write
            raise OSError(f"short write to {path} ({written} of {len(data)} bytes)")
    finally:
        os.close(fd)


def host_dir(home: str | os.PathLike[str], host: str) -> Path:
    return Path(home) / ".rge" / "logs" / host


def log_date(name: str) -> date | None:
    """The date of an RGE log file name, or None for any other name (including impossible dates)."""
    m = LOG_NAME.fullmatch(name)
    if not m:
        return None
    try:
        return date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return None


def log_day(now: datetime) -> date:
    """Calendar date of `now` in the local timezone (not UTC)."""
    return now.astimezone().date()


def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) in _LINK_TAGS


def _same(a: str, b: str) -> bool:
    return os.path.normcase(a) == os.path.normcase(b)


def _dir_problem(p: str) -> str | None:
    """None when `p` is a real folder at its own path; else why not. Raises FileNotFoundError / OSError."""
    st = os.lstat(p)
    if _is_link(st):
        return "is a link or junction"
    if not stat.S_ISDIR(st.st_mode):
        return "is not a folder"
    if not _same(os.path.realpath(p), os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))):
        return "resolves to another place"
    return None


def _chain_problem(log_dir: str) -> str | None:
    """The host folder and its two parents (~/.rge/logs, ~/.rge) must be real folders. Raises FileNotFoundError when
    one is missing, OSError when one cannot be inspected."""
    # Check top-down so a redirected parent is reported even if the host folder is missing.
    for p in (os.path.dirname(os.path.dirname(log_dir)), os.path.dirname(log_dir), log_dir):
        why = _dir_problem(p)
        if why:
            return f"{p} {why}"
    return None


def _file_ok(path: str, real_dir: str, st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode) and not _is_link(st) and st.st_nlink == 1 and \
        _same(os.path.realpath(path), os.path.join(real_dir, os.path.basename(path)))


def append_record(log_dir: str | os.PathLike[str], rec: dict[str, Any], now: datetime, *,
                  prune: bool = False) -> Path | None:
    """Append one JSON line to today's file in `log_dir`; return the path, or None if the target file is unsafe.

    Accepts a user-redirected folder (only pruning requires real folders). With `prune=True`, creating today's first
    file also prunes old logs (never raises); pass it only for RGE's own host log folder, not custom directories.
    """
    log_dir = os.path.abspath(os.fspath(log_dir))
    os.makedirs(log_dir, exist_ok=True)
    real_dir = os.path.realpath(log_dir)
    day = log_day(now)
    data = (json.dumps(rec, ensure_ascii=True) + os.linesep).encode("ascii")  # avoids lone-surrogate encode errors
    primary = os.path.join(log_dir, f"{day.isoformat()}.jsonl")
    created = False
    if not os.path.lexists(primary):
        try:
            _write_line(primary, data, new=True)
            created = True
        except FileExistsError:
            pass
    path = primary
    if not created:
        n = 0
        while True:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                break  # a new split file (or a primary removed meanwhile): created by the append below
            if not _file_ok(path, real_dir, st):
                return None
            if st.st_size < LOG_MAX_BYTES:
                break
            n += 1
            path = os.path.join(log_dir, f"{day.isoformat()}.{n}.jsonl")
        _write_line(path, data, new=False)
    if created and prune:
        try:
            prune_folder(log_dir, before=day - timedelta(days=KEEP_DAYS - 1),
                         deadline=time.monotonic() + AUTO_BUDGET_S)
        except Exception:
            pass
    return Path(path)


@dataclass
class PruneResult:
    folder: str
    missing: bool = False
    refused: str | None = None
    deleted: list[str] = field(default_factory=list)
    would_delete: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    out_of_time: bool = False


def prune_folder(log_dir: str | os.PathLike[str], before: date, *, dry_run: bool = False,
                 deadline: float | None = None) -> PruneResult:
    """Remove RGE log files in `log_dir` dated before `before` (never a later date). Never raises for file problems:
    they are reported in the result. A folder that is missing is reported as `missing`, an unsafe one as `refused`."""
    log_dir = os.path.abspath(os.fspath(log_dir))
    res = PruneResult(folder=log_dir)
    try:
        why = _chain_problem(log_dir)
    except FileNotFoundError:
        res.missing = True
        return res
    except OSError as exc:
        res.refused = f"{log_dir} cannot be inspected ({exc})"
        return res
    if why:
        res.refused = why
        return res
    try:
        dst = os.lstat(log_dir)
        ident = (dst.st_dev, dst.st_ino)
        real_dir = os.path.realpath(log_dir)
    except OSError as exc:
        res.refused = f"{log_dir} cannot be read ({exc})"
        return res

    def names() -> Iterator[str]:
        """Stream entries under a deadline so pruning can stop early; sort when there is no deadline."""
        try:
            if deadline is None:
                yield from sorted(os.listdir(log_dir))
            else:
                with os.scandir(log_dir) as it:
                    for entry in it:
                        yield entry.name
        except OSError as exc:
            res.refused = f"{log_dir} cannot be read ({exc})"

    def out_of_time() -> bool:
        if deadline is not None and time.monotonic() > deadline:
            res.out_of_time = True
            return True
        return False

    listing = names()
    for name in listing:
        if out_of_time():
            break
        d = log_date(name)
        if d is None or d >= before:
            continue
        path = os.path.join(log_dir, name)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            res.failed.append(f"{path} (cannot be inspected: {exc})")
            continue
        if not _file_ok(path, real_dir, st):
            res.skipped.append(f"{path} (a link, junction, hard-linked or not a regular file)")
            continue
        if dry_run:
            res.would_delete.append(path)
            continue
        if out_of_time():
            break
        try:
            now_st = os.lstat(log_dir)
            if (now_st.st_dev, now_st.st_ino) != ident or _chain_problem(log_dir):
                res.refused = f"{log_dir} changed while RGE was removing old logs"
                break
            st2 = os.lstat(path)
            if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or not _file_ok(path, real_dir, st2):
                res.skipped.append(f"{path} (it changed while RGE was running)")
                continue
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            res.failed.append(f"{path} ({exc})")
            continue
        res.deleted.append(path)
    listing.close()  # closes the scandir handle when the loop stopped early
    return res
