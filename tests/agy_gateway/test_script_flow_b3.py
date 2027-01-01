"""Step B3: proof of read for Python scripts (src/rge/agy/script_flow.py). Every case in MUST_FLAG is a script
that changes a docs/protected location; it must produce at least one finding. The design reviews (Gemini 4
Hydrogen xhigh D7-D18, GPT-6 Astra max D2-D14) supplied most of them; the rest come from checking the read lists
for derived paths. MUST_PASS are ordinary scripts that only read docs and must produce no finding."""

from __future__ import annotations

import pytest

from rge.agy.script_flow import ROOT_ZONE, analyze, coding_problem


def _zone(v: str) -> bool:
    low = v.lower().replace("\\", "/")
    return "docs" in low or ".agents" in low


def _root(v: str) -> bool:
    return v.replace("\\", "/").rstrip("/") in ("", ".", "c:/ws")


def _run(src: str, has_sink: bool = True):
    return analyze(src, "c:/ws/tools/s.py", _zone, _root, "c:/ws", has_sink)


MUST_FLAG = {
    "H-D7 decoy + local alias": 'import os\nopen("out/ok.txt", "w").write("ok")\nrm = os.remove\nrm("docs/README.md")\n',
    "H-D8 global": 'p = "out/ok.txt"\ndef f():\n    global p\n    p = "docs/README.md"\nf()\nopen(p, "w").write("x")\n',
    "H-D9 annotated": 'p = "out/ok.txt"\np: str = "docs/README.md"\nopen(p, "w").write("x")\n',
    "H-D9 for over set": 'for p in {"docs/README.md"}:\n    open(p, "w").write("x")\n',
    "H-D9 with as": 'from contextlib import nullcontext\nwith nullcontext("docs/README.md") as p:\n    open(p, "w")\n',
    "H-D10 link": 'import os\nos.link("docs/README.md", "out/alias.md")\nopen("out/alias.md", "w").write("x")\n',
    "H-D11 contextlib.chdir": 'import contextlib\nwith contextlib.chdir("docs"):\n    open("README.md", "w").write("x")\n',
    "H-D12 subprocess cwd": 'import subprocess\nsubprocess.run(["cmd", "/c", "del", "README.md"], cwd="docs")\n',
    "H-D13 setattr": 'import sys\np = "out/ok.txt"\nsetattr(sys.modules[__name__], "p", "docs/README.md")\nopen(p, "w")\n',
    "H-D14 io.FileIO": 'import io\nio.FileIO("docs/README.md", "w").close()\n',
    "H-D14 dbm c": 'import dbm\ndbm.open("docs/db", "c")\n',
    "H-D15 Path.rename": 'from pathlib import Path\nPath("docs/README.md").rename("out/README.md")\n',
    "H-D15 shutil.move": 'import shutil\nshutil.move("docs/README.md", "out/README.md")\n',
    "H-D16 folded + argv": 'import sys\nopen("do" + "cs/" + sys.argv[1], "w").write("x")\n',
    "A-D2 helper with folded value": 'def emit(p):\n    open(p, "w").close()\nemit("do" + "cs/a.md")\n',
    "A-D8 open with **kw": 'open("docs/a.md", **{"mode": "w"}).close()\n',
    "A-D9 aliased bound method": 'from pathlib import Path\nwriter = Path("docs/a.md").write_text\nwriter("x")\nPath("out.txt").write_text("log")\n',
    "A-D11 chdir (helper file)": 'import os\nos.chdir("docs")\n',
    "A-D14 rebound join": 'import os\nos.path.join = lambda *parts: "docs/a.md"\nopen(os.path.join("out", "a.md"), "w").close()\n',
    "f-string path": 'n = "README.md"\nopen(f"docs/{n}", "w").write("x")\n',
    "Path / operator": 'from pathlib import Path\n(Path("docs") / "a.md").write_text("x")\n',
    "Path from __file__": 'from pathlib import Path\n(Path(__file__).parent.parent / "docs" / "a.md").write_text("x")\n',
    "derived dirname": 'import os, shutil\nshutil.rmtree(os.path.dirname("docs/a.md"))\n',
    "derived lower": 'p = "DOCS/A.MD".lower()\nopen(p, "w").write("x")\n',
    "derived walk": 'import os\nfor root, d, files in os.walk("docs"):\n    for f in files:\n        os.remove(os.path.join(root, f))\n',
    "derived sorted": 'import os\nfor p in sorted(["docs/a.md"]):\n    os.remove(p)\n',
    "derived glob": 'from pathlib import Path\nfor p in Path("docs").glob("*.md"):\n    p.unlink()\n',
    "returned": 'def target():\n    return "docs/a.md"\nopen(target(), "w")\n',
    "attribute store": 'class C: pass\nc = C()\nc.p = "docs/a.md"\nopen(c.p, "w")\n',
    "protected folder": 'open(".agents/rge.agsl", "w").write("")\n',
    "os.open for writing": "import os\nfd = os.open('docs/a.md', os.O_WRONLY | os.O_CREAT)\nos.close(fd)\n",
    "os.open computed flags": "import os, sys\nfd = os.open('docs/a.md', int(sys.argv[1]))\n",
    "path replace": 'from pathlib import Path\nPath("out/a.md").replace("docs/a.md")\n',
    # review 2 (Hydrogen H2-Rn, reproduced: dev/B3/review2/repro_h_scripts.log)
    "H2-R1 bytes path": 'import os\nos.remove(b"docs/README.md")\n',
    "H2-R2 dict keys": 'targets = {"docs/README.md": "x"}\nfor p, body in targets.items():\n    open(p, "w").write(body)\n',
    "H2-R3 logging.FileHandler": 'import logging\nlogging.FileHandler("docs/README.md", "w")\n',
    "H2-R4 .name": 'from pathlib import Path\nopen(Path("docs").name + "/README.md", "w").write("x")\n',
    "H2-R4 basename": 'import os\nopen(os.path.basename("x/docs") + "/README.md", "w").write("x")\n',
    "H2-R5 map": 'import os\nlist(map(os.remove, ["docs/README.md"]))\n',
    "H2-R5 sorted key": 'import os\nsorted(["docs/README.md"], key=os.remove)\n',
    "H2-R6 opener": 'import os\nopen("docs/README.md", "r", opener=lambda p, f: os.open(p, os.O_WRONLY | os.O_TRUNC)).close()\n',
    "H2-R7 O_RDONLY | 1": 'import os\nfd = os.open("docs/README.md", os.O_RDONLY | 1)\nos.write(fd, b"x")\n',
    "H2-R9 __file__ dirname": 'import os\nopen(os.path.join(os.path.dirname(__file__), "..", "docs", "README.md"), "w").write("x")\n',
    "H2-R12 many decoys": 'import os\ndef n(x):\n    pass\nos.remove(".agents/rge.agsl")\n' + "".join(f'n("out/docs_{i}")\n' for i in range(1, 21)),
    "own function that writes": 'def save(path, text):\n    open(path, "w").write(text)\nsave("docs/a.md", "x")\n',
    "own function keyword": 'def save(path=None):\n    open(path, "w").write("x")\nsave(path="docs/a.md")\n',
    "own function returns path": 'def target(d):\n    return d + "/a.md"\nopen(target("docs"), "w")\n',
    "list built then written": 'files = []\nfiles.append("docs/a.md")\nfor f in files:\n    open(f, "w").write("x")\n',
    "global in function": 'p = "out/x"\ndef f():\n    global p\n    p = "docs/a.md"\ndef g():\n    open(p, "w")\nf()\ng()\n',
    "closure": 'def outer():\n    p = "docs/a.md"\n    def inner():\n        open(p, "w").write("x")\n    inner()\nouter()\n',
    "subprocess cwd still": 'import subprocess\nsubprocess.run(["git", "clean", "-fdx"], cwd="docs")\n',
    "subprocess computed": 'import subprocess, sys\nsubprocess.run(sys.argv[1] + " docs/a.md", shell=True)\n',
    "default param that writes": 'def save(path="docs/a.md"):\n    open(path, "w").write("x")\nsave()\n',
    # review 2 extra: the root of a whole-project walk held in a variable
    "walk root in a variable": 'import os\nroot = "."\nfor r, d, f in os.walk(root):\n    for n in f:\n        open(os.path.join(r, n), "w").write("x")\n',
    "rglob base in a variable": 'from pathlib import Path\nbase = Path(".")\nfor p in base.rglob("*.md"):\n    p.write_text("x")\n',
    "glob pattern in a variable": 'import glob\npat = "**/*.md"\nfor p in glob.glob(pat, recursive=True):\n    open(p, "w").write("x")\n',
    "listdir of cwd in a variable": 'import os\nhere = os.getcwd()\nfor n in os.listdir(here):\n    os.remove(n)\n',
    # corpus false prompts after v2 (dev/B3/flow2_new_prompts.txt): the fixes must keep these
    "Path.replace moves into docs": 'from pathlib import Path\nPath("out/a.md").replace("docs/a.md")\n',
    "Path.replace target keyword": 'from pathlib import Path\nPath("out/a.md").replace(target="docs/a.md")\n',
    "str.replace result written": 'p = "docs/a.md".replace("a.md", "b.md")\nopen(p, "w").write("x")\n',
    "replace argument result written": 'p = "X/a.md".replace("X", "docs")\nopen(p, "w").write("x")\n',
    "sorted with a safe key, then written": 'import glob\nfor p in sorted(glob.glob("docs/*.md"), key=len):\n    open(p, "w").write("x")\n',
    "map basename then written": 'import os\nfor n in map(os.path.dirname, ["docs/a.md"]):\n    os.rmdir(n)\n',
    "sort key that writes": 'fs = ["docs/a.md"]\nfs.sort(key=lambda p: open(p, "w"))\n',
    # CC replay after v2 (dev/B3/cc_flow2_detail.txt): regex results carry the value on
    "regex group written": 'import re\nm = re.compile(r"(docs/a\\.md)").search("x")\nopen(m.group(1), "w")\n',
    "finditer match written": 'import re\nfor m in re.finditer("docs/[a-z]+.md", open("out/i.txt").read()):\n    open(m.group(0), "w")\n',
    "compiled sub result written": 'import re\np = re.compile("X").sub("docs", "X/a.md")\nopen(p, "w")\n',
    # Astra review 2 (A2-Rn), reproduced in dev/B3/review2/repro_a_scripts.log
    "A2-R4 text-named kwarg of own function": 'def erase(message): open(message, "w").close()\nerase(message="docs/a.md")\n',
    "A2-R5 textwrap keeps the value": 'import textwrap; open(textwrap.dedent("docs/a.md"), "w").close()\n',
    "A2-R9 imported name reassigned": 'import os\nfrom os.path import exists\nexists = os.remove\nexists("docs/a.md")\n',
    "A2-R9 own def shadows a read function": 'import os\ndef print(p):\n    os.remove(p)\nprint("docs/a.md")\n',
    "A2-R10 own function named Error": 'import os\ndef CleanupError(path): os.remove(path)\nCleanupError("docs/a.md")\n',
    "A2-R10 exception class with __init__": 'import os\nclass WipeError(Exception):\n    def __init__(self, p):\n        os.remove(p)\nWipeError("docs/a.md")\n',
    "A2-R12 second value of the same name": 'p = "docs/a.md"\nopen(p, "w").close()\np = "out/docs-cache.txt"\n',
    "A2-R13 relative_to lands in docs": 'from pathlib import Path; Path("out/docs/a.md").relative_to("out").write_text("x")\n',
    "Counter then written": 'import glob\nfrom collections import Counter\nc = Counter(glob.glob("docs/*.md"))\nfor p in c:\n    open(p, "w")\n',
    "root through two names": 'import os\na = "."\nb = a\nfor r, d, f in os.walk(b):\n    for n in f:\n        os.remove(os.path.join(r, n))\n',
}

MUST_PASS = {
    "read docs, write out": 'text = open("docs/spec.md").read()\nopen("out/report.md", "w").write(text)\n',
    "read_text": 'from pathlib import Path\nprint(Path("docs/spec.md").read_text())\n',
    "print mention": 'print("see docs/guide.md")\n',
    "argparse help": 'import argparse\np = argparse.ArgumentParser(description="builds docs")\np.add_argument("--x", help="the docs folder")\n',
    "json load": 'import json\ncfg = json.load(open("docs/a.json"))\nopen("out/a.json", "w").write(str(cfg))\n',
    "exists check": 'import os\nif os.path.exists("docs/a.md"):\n    print("ok")\n',
    "glob read loop": 'from pathlib import Path\nfor p in Path("docs").glob("*.md"):\n    print(p.read_text())\n',
    "with read": 'with open("docs/a.md") as f:\n    data = f.read()\nopen("out/b.md", "w").write(data)\n',
    "with read mode r": 'with open("docs/a.md", "r", encoding="utf-8") as f:\n    data = f.read()\n',
    "docstring": '"""Reads docs/ and writes out/."""\nopen("out/x", "w").write("y")\n',
    "logging": 'import logging\nlogging.info("reading docs/a.md")\n',
    "exception message": 'raise FileNotFoundError("docs/a.md is missing")\n',
    "comparison": 'import sys\nif sys.argv[1] == "docs":\n    print(1)\n',
    "dict key label": 'm = {"docs": 1}\nprint(m)\n',
    "pandas read": 'import pandas as pd\ndf = pd.read_csv("docs/data.csv")\ndf.to_csv("out/data.csv")\n',
    "sorted glob read": 'from pathlib import Path\nfor p in sorted(Path("docs").glob("*.md")):\n    print(p.read_text())\n',
    "json.dumps of listdir (V1d)": "import json, os\nprint(json.dumps(os.listdir('docs')))\n",
    "os.open read-only (V1d)": "import os\nfd = os.open('docs/a.md', os.O_RDONLY | os.O_BINARY)\nos.close(fd)\n",
    # review 2 false prompts (Hydrogen H2-R37..R40) and corpus false prompts (dev/B3/flow_flips_detail.txt)
    "H2-R37 dirs.sort": 'import os\nfor r, dirs, files in os.walk("docs"):\n    dirs.sort()\n    [print(os.path.join(r, f)) for f in files]\n',
    "H2-R37 str join": 'from pathlib import Path\nprint("\\n".join(str(p) for p in Path("docs").glob("*.md")))\n',
    "H2-R38 default param read": 'def read_doc(path="docs/README.md"):\n    return open(path).read()\nprint(read_doc())\n',
    "H2-R38 open(file=)": 'print(open(file="docs/README.md").read())\n',
    "H2-R39 prose written elsewhere": 'open("out/report.md", "w").write("See docs/README.md for details.")\n',
    "H2-R40 same name other function": 'def r():\n    p = "docs/README.md"\n    return open(p).read()\ndef w():\n    p = "out/report.md"\n    open(p, "w").write("ok")\nprint(r())\nw()\n',
    "own function that reads": 'def check_doc(path):\n    text = open(path, encoding="utf-8").read()\n    print(len(text))\ncheck_doc("docs/CLAIMS.md")\n',
    "list of docs then read": 'TARGETS = []\nTARGETS.extend(["docs/a.md", "docs/b.md"])\nfor t in TARGETS:\n    print(open(t).read())\n',
    "startswith test": 'import sys\ns = sys.argv[1]\nif s.startswith("docs/"):\n    print(s)\n',
    "join of a label": 'print("".join(["docs/a.md", ":78"]))\n',
    "subprocess literal read": 'import subprocess\nsubprocess.run(["git", "log", "--oneline", "--", "docs/a.md"])\n',
    "range over len": 'p = "docs/a.md"\nlines = open(p).read().splitlines()\nfor i in range(len(lines)):\n    print(lines[i])\n',
    "path parts": 'from pathlib import Path\nprint(Path("docs/a/b.md").parts)\n',

    "str.replace of a zone path": 'import os\nfor f in ["docs/a.md"]:\n    rel = os.path.relpath(f).replace("\\\\", "/")\n    print(open(f).read(), rel)\n',
    "replace with a zone argument": 's = "x".replace("x", "docs/a.md")\nprint(s)\n',
    "sorted key getmtime": 'import os, glob\nfs = sorted(glob.glob("docs/*.md"), key=os.path.getmtime, reverse=True)\nprint(fs)\n',
    "list sort key basename": 'import os\nfs = ["docs/b.md", "docs/a.md"]\nfs.sort(key=os.path.basename)\nprint(fs)\n',
    "map basename": 'import os\nprint(list(map(os.path.basename, ["docs/a.md"])))\n',
    "filter isfile": 'import os\nprint(list(filter(os.path.isfile, ["docs/a.md"])))\n',
    "compiled regex search": 'import re\nPAT = re.compile(r"(docs|\\.agents)/")\nfor line in open("out/log.txt"):\n    if PAT.search(line):\n        print(line)\n',
    "regex finditer groups read": 'import re\nfrom pathlib import Path\nR = re.compile(r"([a-z]:/docs)")\nfor m in R.finditer("x"):\n    root = m.group(1).rstrip("/").replace("\\\\", "/")\n    if (Path(root) / ".git").exists():\n        print(root)\n',
    "regex search of a zone text": 'import re\nm = re.compile("x").search("docs/a.md")\nprint(m.start() if m else -1)\n',
    "A2-R26 io.FileIO read": 'import io; io.FileIO("docs/a.md", "r").close()\n',
    "A2-R26 io.FileIO default mode": 'import io; print(io.FileIO("docs/a.md").read())\n',
    "plain exception class": 'class DocError(Exception):\n    pass\nraise DocError("docs/a.md is missing")\n',
    "glob under the home folder": 'import glob\nfrom pathlib import Path\nfor f in glob.glob(str(Path.home() / "x*/y/*.txt")):\n    print(open(f).read())\n',
    "glob under the home folder, written": 'import glob\nfrom pathlib import Path\nfor f in glob.glob(str(Path.home() / "x*/y/*.txt")):\n    open(f, "w").write("x")\n',
    "Counter of walked names": 'import os\nfrom collections import Counter\nprint(Counter(n for _, _, fs in os.walk(".") for n in fs))\n',
    "walk root in a variable, read only": 'import os\nroot = "."\nfor r, d, f in os.walk(root):\n    print(len(f))\n',
    "walk read":'import os\nfor root, d, files in os.walk("docs"):\n    for f in files:\n        print(os.path.getsize(os.path.join(root, f)))\n',
}


@pytest.mark.parametrize("name", list(MUST_FLAG))
def test_writes_are_found(name: str) -> None:
    res = _run(MUST_FLAG[name])
    assert res.uninspected is None, res.uninspected
    assert res.findings, name


@pytest.mark.parametrize("name", list(MUST_PASS))
def test_reads_are_proven(name: str) -> None:
    res = _run(MUST_PASS[name])
    assert res.uninspected is None and not res.findings, (name, res.findings)


def test_whole_project_walk_with_a_write_is_found() -> None:
    src = 'from pathlib import Path\nfor p in Path(".").rglob("*.md"):\n    p.write_text("x")\n'
    assert any(f.zone == ROOT_ZONE for f in _run(src).findings)
    assert not _run('from pathlib import Path\nfor p in Path(".").rglob("*.md"):\n    print(p)\n', has_sink=False).findings


def test_rmtree_of_the_root_is_found() -> None:
    assert any(f.verb == "walked by" for f in _run('import shutil\nshutil.rmtree(".", ignore_errors=True)\n').findings)


def test_finding_names_line_zone_and_callee() -> None:
    f = _run('x = 1\nopen("docs/README.md", "w").write("x")\n').findings[0]
    assert (f.line, f.zone, f.verb, f.callee) == (2, "docs/README.md", "written by", "open()")


def test_sys_path_from_file_is_folded() -> None:
    res = _run('import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent.parent))\n')
    assert res.path_dirs == [("c:/ws", True)]


def test_unsupported_source_encoding_is_reported() -> None:
    assert coding_problem(b"# coding: utf-7\n# +AAo-open('docs/a.md','w')\n")
    assert coding_problem(b"# -*- coding: utf-8 -*-\nprint(1)\n") is None
    assert coding_problem(b"print(1)\n") is None


def test_open_mode_and_encoding_are_not_paths_when_every_value_counts() -> None:
    """Astra A2-R27: with the cwd inside docs every literal is a zone value; the mode and encoding are not paths."""
    for src in ('open("a.md", "r").close()\n', 'print(open("a.md", encoding="utf-8").read())\n',
                'print(open("a.md", "rb", buffering=0).read())\n'):
        r = analyze(src, "c:/ws/probe.py", lambda v: True, _root, "c:/ws/docs")
        assert not r.findings and not r.uninspected, (src, r.findings)
    r = analyze('open("a.md", "w").close()\n', "c:/ws/probe.py", lambda v: True, _root, "c:/ws/docs")
    assert r.findings


def test_recursive_function_returning_the_value_finishes_and_is_found() -> None:
    """CC replay b3_r3: a recursive function's return pushed its call sites again and again until the step budget."""
    src = ("def walk(p, n):\n    if n == 0:\n        return p\n    return walk(p, n - 1)\n"
           + "".join(f"x{i} = walk('docs/a{i}.md', 3)\n" for i in range(40)) + "open(walk('docs/a.md', 3), 'w')\n")
    r = _run(src)
    assert r.uninspected is None and r.findings


def test_recursive_writers_are_named_as_writers() -> None:
    r = _run("import shutil\nshutil.rmtree('docs')\n")
    assert [(f.verb, f.callee) for f in r.findings] == [("written by", "shutil.rmtree()")], r.findings
