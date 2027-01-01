"""B2: `rge check` accepts a policy file that starts with a UTF-8 BOM, as `rge validate` and the hook already do."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rge.cli import main

POLICY = "RULE DENY-DOCS : EVERYONE cannot write_file ON DocsDir -> deny ;\n"


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
def test_check_reads_policy_with_or_without_bom(tmp_path: Path, capsys: pytest.CaptureFixture[str], bom: bytes) -> None:
    pol = tmp_path / "p.agsl"
    pol.write_bytes(bom + POLICY.encode("utf-8"))
    rc = main(["check", "--policy", str(pol), "--agent", "a1", "--action", "write_file", "--resource", "DocsDir"])
    out = json.loads(capsys.readouterr().out)
    assert rc in (0, None)
    assert out["decision"] == "deny"
    assert out["policy_ids"] == ["DENY-DOCS"]
