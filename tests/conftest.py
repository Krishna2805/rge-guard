"""Item 8: the hooks now write dated logs under ~/.rge/logs and remove old ones there. Every test gets its own
throw-away home (USERPROFILE/HOME, inherited by subprocesses) and the in-process Antigravity hook logs into it, so no
test writes to or prunes a real home (tests that set their own USERPROFILE still override this)."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

# Generated tests: the same examples on every run (a failure can be repeated), no time limit per example, no cache folder.
settings.register_profile("rge", max_examples=150, derandomize=True, deadline=None, database=None,
                          suppress_health_check=[HealthCheck.function_scoped_fixture])
settings.load_profile("rge")


@pytest.fixture(autouse=True)
def _rge_logs_in_a_throwaway_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path_factory.mktemp("rge_home")
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    import rge.agy.hook as agy_hook

    monkeypatch.setattr(agy_hook, "_log_dir", lambda _home: str(home / ".rge" / "logs" / "antigravity"))
    return home
