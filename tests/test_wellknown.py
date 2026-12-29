import webrecon.config as config_module
import webrecon.wellknown as wellknown
from webrecon.backoff import BlockTracker
from webrecon.models import Service
from webrecon.scope import Scope
from webrecon.toolrunner import RunBudget


def test_looks_present_flags_different_status():
    assert wellknown._looks_present((200, 500), (404, 120)) is True


def test_looks_present_ignores_soft_404_same_status_same_size():
    # Site serves an identical generic page for any unknown path.
    assert wellknown._looks_present((200, 1200), (200, 1200)) is False


def test_looks_present_flags_same_status_but_meaningfully_different_size():
    # Same 200, but the real file is clearly not the generic soft-404 page.
    assert wellknown._looks_present((200, 50), (200, 1200)) is True


def test_looks_present_treats_4xx_as_absent_regardless_of_baseline():
    assert wellknown._looks_present((404, 10), (404, 10)) is False


def test_looks_present_with_no_baseline_falls_back_to_plain_status():
    assert wellknown._looks_present((200, 10), None) is True
    assert wellknown._looks_present((404, 10), None) is False


def test_looks_present_network_failure_is_never_a_hit():
    assert wellknown._looks_present(None, (200, 10)) is False


def test_content_confirms_true_when_no_marker_defined_for_path():
    assert wellknown._content_confirms("/robots.txt", "anything at all") is True


def test_content_confirms_true_when_body_contains_marker():
    assert wellknown._content_confirms("/openapi.json", '{"openapi": "3.0.0", "paths": {}}') is True
    assert wellknown._content_confirms("/swagger-ui.html", "<html>Swagger UI</html>") is True


def test_content_confirms_false_when_body_lacks_any_marker():
    # The exact false positive this guards against: something 200s at
    # /openapi.json that isn't actually an OpenAPI spec.
    assert wellknown._content_confirms("/openapi.json", "<html><body>404 - page not found</body></html>") is False


def test_probe_well_known_drops_non_spec_200_at_api_spec_path(monkeypatch):
    # Reproduces a real false positive: a catch-all route 200s at
    # /openapi.json with ordinary HTML, which differs from the (404)
    # baseline and would have been flagged "present" before content
    # validation was added.
    monkeypatch.setattr(wellknown, "CONFIG", config_module.Config(dry_run=False))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="app.example.com", url="https://app.example.com", status=200, source="httpx"),
    ]
    errors: list[str] = []

    monkeypatch.setattr(wellknown, "_calibrate", lambda url, timeout: wellknown.FetchResult(404, 10, {}, "not found"))

    def _fake_fetch(url, timeout):
        if url.endswith("/openapi.json"):
            return wellknown.FetchResult(200, 300, {}, "<html><body>Welcome to the app</body></html>")
        return wellknown.FetchResult(404, 10, {}, "not found")

    monkeypatch.setattr(wellknown, "_fetch", _fake_fetch)

    endpoints = wellknown.probe_well_known(services, scope, budget, errors, BlockTracker())

    assert endpoints == []


def test_probe_well_known_keeps_a_real_openapi_hit(monkeypatch):
    monkeypatch.setattr(wellknown, "CONFIG", config_module.Config(dry_run=False))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="api.example.com", url="https://api.example.com", status=200, source="httpx"),
    ]
    errors: list[str] = []

    monkeypatch.setattr(wellknown, "_calibrate", lambda url, timeout: wellknown.FetchResult(404, 10, {}, "not found"))

    def _fake_fetch(url, timeout):
        if url.endswith("/openapi.json"):
            return wellknown.FetchResult(200, 300, {}, '{"openapi": "3.0.0", "paths": {"/users": {}}}')
        return wellknown.FetchResult(404, 10, {}, "not found")

    monkeypatch.setattr(wellknown, "_fetch", _fake_fetch)

    endpoints = wellknown.probe_well_known(services, scope, budget, errors, BlockTracker())

    assert any(e.url == "https://api.example.com/openapi.json" for e in endpoints)


def test_probe_well_known_dry_run_filters_to_known_hosts(monkeypatch):
    monkeypatch.setattr(wellknown, "CONFIG", config_module.Config(dry_run=True))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="www.example.com", url="https://www.example.com", status=200, source="httpx"),
    ]
    errors: list[str] = []
    endpoints = wellknown.probe_well_known(services, scope, budget, errors, BlockTracker())

    hosts_found = {e.url.split("/")[2] for e in endpoints}
    assert hosts_found == {"www.example.com"}


def test_probe_well_known_skips_already_given_up_host(monkeypatch):
    monkeypatch.setattr(wellknown, "CONFIG", config_module.Config(dry_run=False))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="blocked.example.com", url="https://blocked.example.com", status=200, source="httpx"),
    ]
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)

    endpoints = wellknown.probe_well_known(services, scope, budget, errors, tracker)

    assert endpoints == []


def test_probe_well_known_blocked_calibration_skips_path_probes(monkeypatch):
    monkeypatch.setattr(wellknown, "CONFIG", config_module.Config(dry_run=False))
    scope = Scope(domains=["*.example.com"])
    budget = RunBudget(max_hosts=200, max_wall_clock_sec=1800)
    services = [
        Service(host="waf.example.com", url="https://waf.example.com", status=200, source="httpx"),
    ]
    errors: list[str] = []
    tracker = BlockTracker(give_up_after=1)

    monkeypatch.setattr(wellknown, "_calibrate", lambda url, timeout: wellknown.FetchResult(403, 10, {"Server": "cloudflare"}))
    fetch_calls = []
    monkeypatch.setattr(wellknown, "_fetch", lambda url, timeout: fetch_calls.append(url) or wellknown.FetchResult(200, 10, {}))

    endpoints = wellknown.probe_well_known(services, scope, budget, errors, tracker)

    assert endpoints == []
    assert fetch_calls == []  # no path probes sent -- calibration alone revealed the block
    assert len(tracker.events) == 1
    assert tracker.events[0].reason == "waf_block_cloudflare"
    assert any("blocked during well-known calibration" in e for e in errors)
