"""Runs the linter, the type checker and all tests side by side and prints a short summary (started by check.ps1).

Full output goes to dev/check/. The type checker has older findings: KNOWN_TYPES lists how many per file and rule, and
the check fails when any count goes up. Lower a number when one is fixed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOGS = REPO / "dev" / "check"
# Records the exact files that passed, for the author's git pre-commit hook. Optional: other machines do not have it.
STAMP = Path(r"C:\Files\Coding\Projects\_workflow\stamp.py")
KNOWN_TYPES: dict[str, int] = {
    "src/rge/agsl/engine.py reportArgumentType": 1,
    "src/rge/agsl/parser.py reportArgumentType": 2,
    "src/rge/agy/script_flow.py reportArgumentType": 3,
    "src/rge/cc/hook.py reportArgumentType": 3,
    "src/rge/cc/hook.py reportCallIssue": 1,
    "src/rge/cc/hook.py reportOptionalMemberAccess": 5,
    "src/rge/cc/hook.py reportOptionalSubscript": 1,
    "src/rge/shared/logfiles.py reportAttributeAccessIssue": 1,
}


def stamp(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(STAMP), *args], capture_output=True, text=True, check=False)


def tail(name: str, lines: int) -> list[str]:
    """The last lines a tool printed, with what it wrote to stderr (a tool that cannot start prints only there)."""
    text = "".join((LOGS / f"{name}{s}.log").read_text(encoding="utf-8", errors="replace") for s in ("", ".err"))
    return [f"  {ln[:200]}" for ln in text.splitlines() if ln.strip()][-lines:]


def type_findings() -> Counter[str] | None:
    try:
        data = json.loads((LOGS / "types.log").read_text(encoding="utf-8"))
        return Counter(f"{Path(d['file']).resolve().relative_to(REPO).as_posix()} {d.get('rule', 'syntax')}"
                       for d in data["generalDiagnostics"] if d["severity"] == "error")
    except (OSError, ValueError, KeyError):
        return None


def main() -> int:
    LOGS.mkdir(parents=True, exist_ok=True)
    before = ""
    if STAMP.is_file():
        r = stamp("begin", str(REPO))
        before = r.stdout.strip()
        if r.returncode != 0 or not before:
            print(f"CHECK FAILED: the files could not be fingerprinted. {r.stderr.strip()[:300]}")
            return 1

    workers = max(2, (os.cpu_count() or 4) // 2)
    jobs = {
        "lint": ["ruff", "check", "--no-cache", "--output-format", "concise", "src", "tests", "scripts", "examples"],
        "types": ["pyright", "--outputjson", "--pythonpath", sys.executable],
        "tests": ["pytest", "-q", "-p", "no:cacheprovider", "-n", str(workers)],
    }
    env = dict(os.environ, PYTHONUTF8="1")
    procs = {}
    for name, cmd in jobs.items():
        with open(LOGS / f"{name}.log", "wb") as out, open(LOGS / f"{name}.err.log", "wb") as err:
            procs[name] = subprocess.Popen([sys.executable, "-m", *cmd], cwd=REPO, env=env, stdout=out, stderr=err)
    codes = {name: p.wait() for name, p in procs.items()}

    ok = True
    if codes["lint"] == 0:
        print("lint   ok")
    else:
        ok = False
        print("lint   FAILED", *tail("lint", 10), sep="\n")

    found = type_findings() if codes["types"] in (0, 1) else None  # 2 and up: Pyright itself failed
    if found is None:
        ok = False
        print("types  FAILED: Pyright did not finish", *tail("types", 5), sep="\n")
    else:
        more = [f"  {k}: {n}, known {KNOWN_TYPES.get(k, 0)}" for k, n in sorted(found.items()) if n > KNOWN_TYPES.get(k, 0)]
        ok = ok and not more
        print("types  FAILED: new findings" if more else f"types  ok ({sum(found.values())} known)", *more, sep="\n")

    last = tail("tests", 1) or ["  no output"]
    if codes["tests"] == 0:
        print(f"tests  ok: {last[0].strip()}")
    else:
        ok = False
        log = (LOGS / "tests.log").read_text(encoding="utf-8", errors="replace").splitlines()
        failed = [f"  {ln[:200]}" for ln in log if ln.startswith(("FAILED ", "ERROR "))][:15]
        print(f"tests  FAILED: {last[0].strip()}", *(failed or tail("tests", 10)), sep="\n")

    if ok and before:
        r = stamp("finish", str(REPO), before)
        if r.returncode != 0:
            ok = False
            print((r.stdout + r.stderr).strip())
    print("CHECK PASSED" if ok else f"CHECK FAILED: details in {LOGS}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
