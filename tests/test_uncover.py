import io

import webrecon.config as config_module
import webrecon.uncover as uncover
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_in_scope_checks_domain_pattern_for_hostnames():
    scope = Scope(domains=["*.example.com"])
    assert uncover._in_scope(scope, "api.example.com") is True
    assert uncover._in_scope(scope, "api.evil.com") is False


def test_in_scope_checks_ip_ranges_for_bare_ips():
    scope = Scope(domains=["example.com"], ip_ranges=["203.0.113.0/24"])
    assert uncover._in_scope(scope, "203.0.113.5") is True
    assert uncover._in_scope(scope, "198.51.100.5") is False


def test_discover_hosts_dry_run_filters_out_of_scope_and_merges_by_name(monkeypatch):
    monkeypatch.setattr(uncover, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    hosts = uncover.discover_hosts(scope, budget, errors)

    names = {h.name for h in hosts}
    assert "legacy-api.example.com" in names
    assert "unrelated-service.badhost.net" not in names
    assert not errors


class _FakePopen:
    """Stands in for subprocess.Popen: a fixed set of JSONL lines on
    stdout, an empty stderr, and no-op process-control methods."""

    def __init__(self, lines: list[dict]):
        self._lines = lines
        self.returncode = 0

    def __call__(self, cmd, **kwargs):
        import json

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


def test_discover_hosts_real_mode_merges_duplicate_ips_and_ports(monkeypatch):
    monkeypatch.setattr(uncover, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(uncover, "binary_available", lambda name: True)
    monkeypatch.setattr(uncover, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen(
        [
            {"ip": "203.0.113.10", "port": 443, "host": "api.example.com"},
            {"ip": "203.0.113.10", "port": 8080, "host": "api.example.com"},
            {"ip": "203.0.113.10", "port": 443, "host": "api.example.com"},  # duplicate, should collapse
            {"ip": "198.51.100.5", "port": 80, "host": "unrelated.badhost.net"},  # out of scope
        ]
    )
    monkeypatch.setattr(uncover.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    hosts = uncover.discover_hosts(scope, budget, errors)

    assert len(hosts) == 1
    host = hosts[0]
    assert host.name == "api.example.com"
    assert host.ips == ["203.0.113.10"]
    assert set(host.ports) == {443, 8080}


def test_discover_hosts_falls_back_to_bare_ip_when_no_hostname(monkeypatch):
    monkeypatch.setattr(uncover, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(uncover, "binary_available", lambda name: True)
    monkeypatch.setattr(uncover, "verify_tool_signature", lambda *a, **k: True)

    fake_popen = _FakePopen([{"ip": "203.0.113.50", "port": 9200}])
    monkeypatch.setattr(uncover.subprocess, "Popen", fake_popen)

    scope = Scope(domains=["example.com"], ip_ranges=["203.0.113.0/24"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    hosts = uncover.discover_hosts(scope, budget, errors)

    assert len(hosts) == 1
    assert hosts[0].name == "203.0.113.50"
    assert hosts[0].ports == [9200]
