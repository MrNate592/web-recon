import io

import webrecon.config as config_module
import webrecon.historical as historical
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_parse_gau_line_extracts_url_and_params():
    ep = historical._parse_gau_line("https://api.example.com/v1/users?id=1\n")
    assert ep is not None
    assert ep.url == "https://api.example.com/v1/users?id=1"
    assert ep.params == ["id"]
    assert ep.source == "historical"
    assert ep.auth_required is None


def test_parse_gau_line_skips_non_url_lines():
    assert historical._parse_gau_line("not a url -- should be skipped silently") is None
    assert historical._parse_gau_line("") is None


def test_discover_historical_dry_run_filters_to_known_hosts(monkeypatch):
    monkeypatch.setattr(historical, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    result = historical.discover_historical(["api.example.com"], scope, budget, errors)

    assert {e.url for e in result} == {
        "https://api.example.com/v1/users?id=1",
        "https://api.example.com/v2/legacy-export",
    }
    assert not errors


class _FakePopen:
    """Stands in for subprocess.Popen: a fixed set of plain-text URL lines
    on stdout, an empty stderr, and no-op process-control methods."""

    def __init__(self, lines: list[str]):
        self._lines = lines
        self.returncode = 0

    def __call__(self, cmd, **kwargs):
        self.stdin = io.StringIO()
        self.stdout = iter(line + "\n" for line in self._lines)
        self.stderr = iter([])
        return self

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        pass

    def kill(self):
        pass


def test_discover_historical_real_mode_dedupes_and_filters_scope(monkeypatch):
    monkeypatch.setattr(historical, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(historical, "binary_available", lambda name: True)
    monkeypatch.setattr(historical, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            "https://api.example.com/v1/users?id=1",
            "https://api.example.com/v1/users?id=1",  # duplicate, should collapse
            "https://evil-thirdparty.net/track.js",  # out of scope, should drop
            "garbage line",
        ]
    )
    monkeypatch.setattr(historical.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    result = historical.discover_historical(["api.example.com"], scope, budget, errors)

    assert [e.url for e in result] == ["https://api.example.com/v1/users?id=1"]


def test_discover_historical_does_not_consult_block_tracker(monkeypatch):
    """Unlike every other endpoint source, historical lookups never touch the
    target, so there's deliberately no BlockTracker parameter at all -- a
    blocked host should still get an archive lookup."""
    monkeypatch.setattr(historical, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    result = historical.discover_historical(["staging.example.com"], scope, budget, errors)

    assert any(e.url == "https://staging.example.com/debug.php" for e in result)
