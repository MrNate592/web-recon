import io
import json

import webrecon.bruteforce as bruteforce
import webrecon.config as config_module
from webrecon.backoff import BlockTracker
from webrecon.models import Service
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_parse_ffuf_line_uses_url_field():
    errors: list[str] = []
    line = json.dumps({"url": "https://api.example.com/admin", "status": 200})
    result = bruteforce._parse_ffuf_line(line, "https://api.example.com", errors)
    assert result is not None
    ep, status = result
    assert ep.url == "https://api.example.com/admin"
    assert ep.source == "bruteforce"
    assert status == 200
    assert not errors


def test_parse_ffuf_line_falls_back_to_input_fuzz():
    errors: list[str] = []
    line = json.dumps({"status": 403, "input": {"FUZZ": "backup"}})
    result = bruteforce._parse_ffuf_line(line, "https://api.example.com/", errors)
    assert result is not None
    ep, status = result
    assert ep.url == "https://api.example.com/backup"
    assert ep.auth_required is True
    assert status == 403


def test_parse_ffuf_line_records_malformed_json_as_error():
    errors: list[str] = []
    assert bruteforce._parse_ffuf_line("not json", "https://api.example.com", errors) is None
    assert errors


def test_brute_force_dry_run_filters_to_known_hosts(monkeypatch):
    monkeypatch.setattr(bruteforce, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="admin.example.com", url="https://admin.example.com", status=401, source="httpx"),
    ]
    errors: list[str] = []
    endpoints = bruteforce.brute_force(services, scope, budget, errors, BlockTracker())

    hosts_found = {e.url.split("/")[2] for e in endpoints}
    assert hosts_found == {"admin.example.com"}


class _FakePopen:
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


def test_bruteforce_one_collects_hits(monkeypatch):
    monkeypatch.setattr(bruteforce, "CONFIG", config_module.Config(dry_run=False))
    fake_popen = _FakePopen(
        [
            {"url": "https://api.example.com/backup", "status": 200},
            {"url": "https://api.example.com/admin", "status": 403},
        ]
    )
    monkeypatch.setattr(bruteforce.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    svc = Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)

    endpoints = bruteforce._bruteforce_one(svc, "wordlist.txt", scope, tracker, errors)

    urls = {e.url for e in endpoints}
    assert urls == {"https://api.example.com/backup", "https://api.example.com/admin"}
    assert tracker.events == []


def test_bruteforce_one_stops_early_on_detected_block(monkeypatch):
    monkeypatch.setattr(bruteforce, "CONFIG", config_module.Config(dry_run=False))
    fake_popen = _FakePopen(
        [
            {"url": "https://api.example.com/a", "status": 200},
            {"url": "https://api.example.com/b", "status": 429},
            {"url": "https://api.example.com/c", "status": 200},
        ]
    )
    monkeypatch.setattr(bruteforce.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    svc = Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)

    endpoints = bruteforce._bruteforce_one(svc, "wordlist.txt", scope, tracker, errors)

    urls = {e.url for e in endpoints}
    assert urls == {"https://api.example.com/a"}  # stopped before "c" was ever processed
    assert len(tracker.events) == 1
    assert tracker.events[0].reason == "rate_limited_429"
    assert tracker.should_skip("api.example.com")
    assert any("looks blocked" in e for e in errors)


def test_brute_force_skips_already_given_up_host(monkeypatch):
    monkeypatch.setattr(bruteforce, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(bruteforce, "binary_available", lambda name: True)
    monkeypatch.setattr(bruteforce, "verify_tool_signature", lambda *a, **k: True)

    def _fail_if_called(*a, **k):
        raise AssertionError("ffuf should never be invoked -- the only target was already blocked")

    monkeypatch.setattr(bruteforce.subprocess, "Popen", _fail_if_called)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="blocked.example.com", url="https://blocked.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)

    endpoints = bruteforce.brute_force(services, scope, budget, errors, tracker)

    assert endpoints == []


def test_brute_force_reports_error_for_missing_wordlist(monkeypatch):
    cfg = config_module.Config(dry_run=False, bruteforce_wordlist="/no/such/wordlist.txt")
    monkeypatch.setattr(bruteforce, "CONFIG", cfg)
    monkeypatch.setattr(bruteforce, "binary_available", lambda name: True)
    monkeypatch.setattr(bruteforce, "verify_tool_signature", lambda *a, **k: True)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx")
    ]
    errors: list[str] = []

    endpoints = bruteforce.brute_force(services, scope, budget, errors, BlockTracker())

    assert endpoints == []
    assert any("wordlist" in e and "not found" in e for e in errors)
