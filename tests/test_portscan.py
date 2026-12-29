import io
import json

import webrecon.config as config_module
import webrecon.portscan as portscan
from webrecon.backoff import BlockTracker
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_parse_naabu_line_extracts_host_and_port():
    errors: list[str] = []
    line = json.dumps({"host": "api.example.com", "ip": "203.0.113.10", "port": 443})
    result = portscan._parse_naabu_line(line, errors)
    assert result == ("api.example.com", 443)
    assert not errors


def test_parse_naabu_line_falls_back_to_ip_when_no_host():
    errors: list[str] = []
    line = json.dumps({"ip": "203.0.113.10", "port": 22})
    assert portscan._parse_naabu_line(line, errors) == ("203.0.113.10", 22)


def test_parse_naabu_line_records_malformed_json_as_error():
    errors: list[str] = []
    assert portscan._parse_naabu_line("not json", errors) is None
    assert errors


def test_scan_ports_dry_run_filters_to_known_hosts(monkeypatch):
    monkeypatch.setattr(portscan, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    result = portscan.scan_ports(["www.example.com"], scope, budget, errors, BlockTracker())

    assert result == {"www.example.com": [80, 443]}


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


def test_scan_ports_real_mode_aggregates_ports_per_host(monkeypatch):
    monkeypatch.setattr(portscan, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(portscan, "binary_available", lambda name: True)
    monkeypatch.setattr(portscan, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            {"host": "api.example.com", "port": 443},
            {"host": "api.example.com", "port": 80},
            {"host": "api.example.com", "port": 443},  # duplicate, should collapse
        ]
    )
    monkeypatch.setattr(portscan.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    result = portscan.scan_ports(["api.example.com"], scope, budget, errors, BlockTracker())

    assert result == {"api.example.com": [80, 443]}


def test_scan_ports_skips_already_given_up_host(monkeypatch):
    monkeypatch.setattr(portscan, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(portscan, "binary_available", lambda name: True)
    monkeypatch.setattr(portscan, "verify_tool_signature", lambda *a, **k: True)

    def _fail_if_called(cmd, **kwargs):
        raise AssertionError("naabu should never be started -- the only host was already blocked")

    monkeypatch.setattr(portscan.subprocess, "Popen", _fail_if_called)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)

    result = portscan.scan_ports(["blocked.example.com"], scope, budget, errors, tracker)

    assert result == {}
