"""End-to-end smoke test using --dry-run: exercises scope filtering,
discovery, and fingerprinting with canned fixtures, no network or external
binaries required. Lead-gen is skipped since it makes a real Anthropic API
call."""

from pathlib import Path

import webrecon.config as config_module
from webrecon.pipeline import run
from webrecon.scope import Scope

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_dry_run_pipeline_respects_scope_and_builds_contract(monkeypatch):
    dry_config = config_module.Config(dry_run=True)
    monkeypatch.setattr(config_module, "CONFIG", dry_config)
    monkeypatch.setattr("webrecon.discovery.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.portscan.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.fingerprint.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.crawl.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.historical.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.uncover.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.cve.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.wellknown.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.bruteforce.CONFIG", dry_config)
    monkeypatch.setattr("webrecon.pipeline.CONFIG", dry_config)

    scope = Scope.from_file(FIXTURES / "scope.sample.json")
    result = run(scope, skip_leads=True)

    host_names = {h.name for h in result.hosts}
    assert "internal-excluded.example.com" not in host_names
    assert "www.example.com" in host_names

    assert all(s.host in host_names for s in result.services)
    assert result.meta.dry_run is True
    assert result.leads == []
    assert result.meta.blocked_events == []
    assert not any("naabu" in e for e in result.meta.errors)
    assert not any("uncover" in e for e in result.meta.errors)
    assert not any("vulnx" in e for e in result.meta.errors)

    # Port scanning: naabu's fixture hits land on Host.ports.
    hosts_by_name = {h.name: h for h in result.hosts}
    assert hosts_by_name["www.example.com"].ports == [80, 443]

    # Broader external discovery (uncover): a brand-new host no other
    # source found, merged into result.hosts with its fixture ports/ips...
    assert "legacy-api.example.com" in host_names
    assert set(hosts_by_name["legacy-api.example.com"].ports) == {8080, 9200}
    # ...an out-of-scope hit dropped rather than silently expanding scope...
    assert "unrelated-service.badhost.net" not in host_names
    # ...and an already-known host's ports merged in (27017 from uncover)
    # alongside naabu's own find (22, 443) -- neither source overwrites
    # the other.
    assert set(hosts_by_name["admin.example.com"].ports) == {22, 443, 27017}

    # Crawl stage: endpoints discovered for in-scope hosts only, and the
    # off-scope third-party asset from the fixture is dropped.
    assert any(e.url == "https://api.example.com/v1/users?id=1" for e in result.endpoints)
    assert all("evil-thirdparty.net" not in e.url for e in result.endpoints)

    # Well-known/API-spec stage: merged in and deduped alongside crawl's.
    assert any(e.url == "https://api.example.com/openapi.json" for e in result.endpoints)

    # Historical (gau) stage: merged in too -- surfaces an archived URL no
    # other stage finds, and the live crawl hit for the same URL wins the
    # dedupe over the (identical, here) archived one.
    assert any(e.url == "https://www.example.com/old-promo-2019.html" for e in result.endpoints)
    assert any(e.url == "https://api.example.com/v1/users?id=1" for e in result.endpoints)

    # Brute-force stage: merged in too, same dedupe rules.
    assert any(e.url == "https://api.example.com/.env" for e in result.endpoints)
    assert len({e.url for e in result.endpoints}) == len(result.endpoints)

    # CVE correlation: nginx on www.example.com picks up fixture CVEs...
    services_by_host = {s.host: s for s in result.services}
    nginx_tech = next(t for t in services_by_host["www.example.com"].tech if t.name == "nginx")
    assert {c.id for c in nginx_tech.cves} == {"CVE-2021-23017", "CVE-2019-20372"}
    # ...while a product with no fixture entry (Express) stays empty.
    express_tech = next(t for t in services_by_host["api.example.com"].tech if t.name == "Express")
    assert express_tech.cves == []
