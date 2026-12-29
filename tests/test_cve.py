import json
import subprocess

import webrecon.config as config_module
import webrecon.cve as cve
from webrecon.models import Service, TechItem
from webrecon.toolrunner import RunBudget


def _service(host: str, tech_names: list[str]) -> Service:
    return Service(
        host=host,
        url=f"https://{host}",
        status=200,
        tech=[TechItem(name=n) for n in tech_names],
        source="httpx",
    )


def test_parse_cve_item_handles_flat_fields():
    match = cve._parse_cve_item(
        {
            "cve_id": "CVE-2021-41773",
            "severity": "critical",
            "cvss_score": 9.8,
            "is_kev": True,
            "is_poc": True,
            "summary": "RCE via path traversal.",
        }
    )
    assert match.id == "CVE-2021-41773"
    assert match.severity == "critical"
    assert match.cvss_score == 9.8
    assert match.is_kev is True
    assert match.has_poc is True
    assert match.summary == "RCE via path traversal."


def test_parse_cve_item_falls_back_to_alternate_field_names():
    match = cve._parse_cve_item(
        {
            "id": "CVE-2019-11043",
            "cvss": {"score": 3.1},
            "kev": False,
            "poc": True,
            "description": "Info exposure.",
        }
    )
    assert match.id == "CVE-2019-11043"
    assert match.cvss_score == 3.1
    assert match.has_poc is True
    assert match.summary == "Info exposure."


def test_parse_cve_item_returns_none_without_an_id():
    assert cve._parse_cve_item({"severity": "high"}) is None


def test_correlate_cves_dry_run_attaches_fixture_matches_by_product_name(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=True))
    services = [_service("www.example.com", ["nginx", "Express"])]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    tech_by_name = {t.name: t for t in services[0].tech}
    assert {c.id for c in tech_by_name["nginx"].cves} == {"CVE-2021-23017", "CVE-2019-20372"}
    assert tech_by_name["Express"].cves == []
    assert not errors


def test_correlate_cves_skips_when_binary_missing(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(cve, "binary_available", lambda name: False)
    services = [_service("www.example.com", ["nginx"])]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    assert services[0].tech[0].cves == []
    assert any("not on PATH" in e for e in errors)


def test_correlate_cves_skips_on_bad_signature(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(cve, "binary_available", lambda name: True)
    monkeypatch.setattr(cve, "verify_tool_signature", lambda *a, **k: False)
    services = [_service("www.example.com", ["nginx"])]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    assert services[0].tech[0].cves == []
    assert any("doesn't look like" in e for e in errors)


class _FakeCompletedProcess:
    def __init__(self, returncode: int, stdout: str, stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_correlate_cves_real_mode_parses_results_and_caches_per_product(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(cve, "binary_available", lambda name: True)
    monkeypatch.setattr(cve, "verify_tool_signature", lambda *a, **k: True)

    calls = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        payload = {
            "count": 1,
            "results": [
                {
                    "cve_id": "CVE-2021-23017",
                    "severity": "high",
                    "cvss_score": 7.7,
                    "is_kev": False,
                    "is_poc": True,
                    "summary": "nginx resolver off-by-one.",
                }
            ],
            "total": 1,
        }
        return _FakeCompletedProcess(0, json.dumps(payload))

    monkeypatch.setattr(cve.subprocess, "run", _fake_run)

    services = [
        _service("www.example.com", ["nginx"]),
        _service("admin.example.com", ["nginx"]),  # same product -- should hit cache, not re-query
    ]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    assert len(calls) == 1  # cached across both services
    for s in services:
        assert {c.id for c in s.tech[0].cves} == {"CVE-2021-23017"}
    assert not errors


def test_correlate_cves_handles_nonzero_returncode(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(cve, "binary_available", lambda name: True)
    monkeypatch.setattr(cve, "verify_tool_signature", lambda *a, **k: True)
    monkeypatch.setattr(cve.subprocess, "run", lambda cmd, **k: _FakeCompletedProcess(1, "", "boom"))

    services = [_service("www.example.com", ["nginx"])]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    assert services[0].tech[0].cves == []
    assert any("vulnx exited 1" in e for e in errors)


def test_correlate_cves_handles_timeout(monkeypatch):
    monkeypatch.setattr(cve, "CONFIG", config_module.Config(dry_run=False))
    monkeypatch.setattr(cve, "binary_available", lambda name: True)
    monkeypatch.setattr(cve, "verify_tool_signature", lambda *a, **k: True)

    def _raise_timeout(cmd, **k):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=1)

    monkeypatch.setattr(cve.subprocess, "run", _raise_timeout)

    services = [_service("www.example.com", ["nginx"])]
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    errors: list[str] = []

    cve.correlate_cves(services, budget, errors)

    assert services[0].tech[0].cves == []
    assert any("exceeded" in e for e in errors)
