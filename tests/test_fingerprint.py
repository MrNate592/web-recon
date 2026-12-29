import json

import webrecon.config as config_module
import webrecon.fingerprint as fingerprint
from webrecon.backoff import BlockTracker
from webrecon.fingerprint import _parse_httpx_line, _parse_tech, probe_services
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_parse_tech_splits_name_and_version():
    items = _parse_tech(["nginx:1.18.0", "Express"])
    assert items[0].name == "nginx"
    assert items[0].version == "1.18.0"
    assert items[1].name == "Express"
    assert items[1].version is None


def test_parse_httpx_line_builds_service():
    line = json.dumps(
        {
            "host": "api.example.com",
            "url": "https://api.example.com",
            "status_code": 200,
            "title": "API",
            "tech": ["Express"],
            "header": {"server": "Express"},
        }
    )
    errors: list[str] = []
    service = _parse_httpx_line(line, errors)
    assert service is not None
    assert service.host == "api.example.com"
    assert service.status == 200
    assert service.tech[0].name == "Express"
    assert not errors


def test_parse_httpx_line_records_malformed_json_as_error():
    errors: list[str] = []
    assert _parse_httpx_line("not json", errors) is None
    assert errors


def test_probe_services_detects_waf_block_and_records_it(monkeypatch):
    monkeypatch.setattr(fingerprint, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(fingerprint, "binary_available", lambda name: True)
    monkeypatch.setattr(fingerprint, "verify_tool_signature", lambda *a, **k: True)

    class _FakeProc:
        returncode = 0
        stdout = json.dumps(
            {
                "host": "waf.example.com",
                "url": "https://waf.example.com",
                "status_code": 403,
                "header": {"server": "cloudflare"},
            }
        ) + "\n"
        stderr = ""

    monkeypatch.setattr(fingerprint.subprocess, "run", lambda *a, **k: _FakeProc())

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)

    services = probe_services(["waf.example.com"], scope, budget, errors, tracker)

    assert len(services) == 1
    assert len(tracker.events) == 1
    assert tracker.events[0].reason == "waf_block_cloudflare"
    assert tracker.should_skip("waf.example.com")
    assert any("looks blocked" in e for e in errors)


def test_probe_services_skips_already_given_up_host(monkeypatch):
    monkeypatch.setattr(fingerprint, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(fingerprint, "binary_available", lambda name: True)
    monkeypatch.setattr(fingerprint, "verify_tool_signature", lambda *a, **k: True)

    def _fail_if_called(*a, **k):
        raise AssertionError("httpx should never be invoked -- the only host was already blocked")

    monkeypatch.setattr(fingerprint.subprocess, "run", _fail_if_called)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)

    services = probe_services(["blocked.example.com"], scope, budget, errors, tracker)

    assert services == []
