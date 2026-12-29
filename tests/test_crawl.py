import io
import json

import webrecon.config as config_module
import webrecon.crawl as crawl
from webrecon.backoff import BlockTracker
from webrecon.models import Service
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_parse_katana_line_extracts_params_and_classifies_js_source():
    errors: list[str] = []
    line = json.dumps(
        {
            "endpoint": "https://api.example.com/v1/internal/debug?verbose=1",
            "method": "GET",
            "source": "https://api.example.com/static/app.js",
        }
    )
    ep = crawl._parse_katana_line(line, errors)
    assert ep is not None
    assert ep.params == ["verbose"]
    assert ep.source == "js"
    assert not errors


def test_parse_katana_line_defaults_to_crawl_source():
    errors: list[str] = []
    line = json.dumps(
        {"endpoint": "https://www.example.com/about.html", "source": "https://www.example.com/"}
    )
    ep = crawl._parse_katana_line(line, errors)
    assert ep is not None
    assert ep.source == "crawl"
    assert ep.method == "GET"


def test_parse_katana_line_records_malformed_json_as_error():
    errors: list[str] = []
    assert crawl._parse_katana_line("not json", errors) is None
    assert errors


class _FakePopen:
    """Stands in for subprocess.Popen: a fixed set of JSONL lines on
    stdout, an empty stderr, and no-op process-control methods."""

    def __init__(self, lines: list[dict]):
        self._lines = lines
        self.returncode = 0

    def __call__(self, cmd, **kwargs):
        self.stdin = io.StringIO()
        self.stdout = iter(json.dumps(d) + "\n" for d in self._lines)
        self.stderr = iter([])
        return self

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        pass

    def kill(self):
        pass


def test_crawl_endpoints_real_mode_drops_out_of_scope_urls(monkeypatch):
    monkeypatch.setattr(crawl, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(crawl, "binary_available", lambda name: True)
    monkeypatch.setattr(crawl, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            {"endpoint": "https://api.example.com/v1/users?id=1", "source": "https://api.example.com/"},
            {"endpoint": "https://evil-thirdparty.net/tracker.js", "source": "https://api.example.com/"},
        ]
    )
    monkeypatch.setattr(crawl.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []
    endpoints = crawl.crawl_endpoints(services, scope, budget, errors, BlockTracker())

    urls = {e.url for e in endpoints}
    assert "https://api.example.com/v1/users?id=1" in urls
    assert all("evil-thirdparty.net" not in u for u in urls)


def test_crawl_endpoints_stops_early_at_endpoint_cap(monkeypatch):
    cfg = config_module.Config(dry_run=False, max_endpoints_total=1)
    monkeypatch.setattr(crawl, "CONFIG", cfg)
    monkeypatch.setattr(crawl, "binary_available", lambda name: True)
    monkeypatch.setattr(crawl, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            {"endpoint": "https://api.example.com/a", "source": "https://api.example.com/"},
            {"endpoint": "https://api.example.com/b", "source": "https://api.example.com/"},
        ]
    )
    monkeypatch.setattr(crawl.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []
    endpoints = crawl.crawl_endpoints(services, scope, budget, errors, BlockTracker())

    assert len(endpoints) == 1
    assert any("cap" in e and "stopped crawl early" in e for e in errors)


def test_crawl_endpoints_skips_seeds_for_already_given_up_host(monkeypatch):
    monkeypatch.setattr(crawl, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(crawl, "binary_available", lambda name: True)
    monkeypatch.setattr(crawl, "verify_tool_signature", lambda *a, **k: True)

    def _fail_if_called(cmd, **kwargs):
        raise AssertionError("katana should never be started -- the only seed was already blocked")

    monkeypatch.setattr(crawl.subprocess, "Popen", _fail_if_called)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="blocked.example.com", url="https://blocked.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)

    endpoints = crawl.crawl_endpoints(services, scope, budget, errors, tracker)

    assert endpoints == []


def test_crawl_endpoints_detects_429_and_records_block(monkeypatch):
    monkeypatch.setattr(crawl, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(crawl, "binary_available", lambda name: True)
    monkeypatch.setattr(crawl, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            {
                "endpoint": "https://api.example.com/a",
                "source": "https://api.example.com/",
                "response": {"status_code": 429},
            },
        ]
    )
    monkeypatch.setattr(crawl.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)

    crawl.crawl_endpoints(services, scope, budget, errors, tracker)

    assert len(tracker.events) == 1
    assert tracker.events[0].host == "api.example.com"
    assert tracker.events[0].reason == "rate_limited_429"
    assert tracker.should_skip("api.example.com")
