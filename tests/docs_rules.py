"""A rule file that also blocks `docs/`: Antigravity's default until item 34. Tests of how commands, paths and scripts are read use it, because a
place that is blocked shows what RGE saw. What the current default does is tested in test_docs_free_b34.py and test_bundled_policy_b4.py."""

from pathlib import Path

DOCS_RULES_FILE = Path(__file__).parent / "agy_gateway" / "fixtures" / "b7_history" / "default_rules_item33.agsl"
DOCS_RULES = DOCS_RULES_FILE.read_bytes().decode("utf-8").replace("\r\n", "\n")
