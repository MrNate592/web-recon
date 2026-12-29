import webrecon.injection as injection
from webrecon.backoff import BlockTracker
from webrecon.http_probe import RawResponse
from webrecon.models import RequestLogEntry
from webrecon.scope import Scope


def test_set_param_get_preserves_other_query_params():
    url, body = injection._set_param("https://api.example.com/search?q=widgets&page=2", "GET", "q", None, "PAYLOAD")
    assert "q=PAYLOAD" in url
    assert "page=2" in url
    assert body is None


def test_set_param_post_merges_into_form_body():
    url, body = injection._set_param("https://api.example.com/login", "POST", "username", "password=x", "PAYLOAD")
    assert url == "https://api.example.com/login"
    assert "username=PAYLOAD" in body
    assert "password=x" in body


def test_sql_error_signal_matches_known_patterns():
    assert injection._sql_error_signal("You have an error in your SQL syntax near...") is not None
    assert injection._sql_error_signal("ORA-00933: SQL command not properly ended") is not None
    assert injection._sql_error_signal("just a normal page, nothing to see") is None


def test_run_injection_probe_rejects_unsupported_method():
    scope = Scope(domains=["*.example.com"])
    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x", "DELETE", "id", scope, BlockTracker(), timeout=5, remaining_requests=5
    )
    assert observation.startswith("ERROR")
    assert block_reason is None
    assert logs == []


def test_run_injection_probe_rejects_missing_url_or_param():
    scope = Scope(domains=["*.example.com"])
    observation, block_reason, logs = injection.run_injection_probe(
        "", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=5
    )
    assert observation.startswith("ERROR")
    assert logs == []

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x", "GET", "", scope, BlockTracker(), timeout=5, remaining_requests=5
    )
    assert observation.startswith("ERROR")
    assert logs == []


def test_run_injection_probe_reflected_payload_verbatim(monkeypatch):
    sent_urls = []

    def _fake(method, url, scope, tracker, *, headers=None, body=None, timeout):
        sent_urls.append(url)
        if len(sent_urls) == 1:
            body_text = "baseline"
        elif len(sent_urls) == 2:
            # Echo back whatever the q param was set to, unescaped.
            import urllib.parse as up

            q = dict(up.parse_qsl(up.urlsplit(url).query)).get("q", "")
            body_text = f"you searched for: {q}"
        else:
            body_text = "page"
        resp = RawResponse(status=200, headers={"Content-Type": "text/html"}, body=body_text.encode("utf-8"))
        log = RequestLogEntry(method=method, url=url, status=200, note=body_text[:50])
        return resp, None, None, log

    monkeypatch.setattr(injection, "send_request", _fake)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/search?q=widgets", "GET", "q", scope, BlockTracker(), timeout=5, remaining_requests=5
    )

    assert block_reason is None
    assert "REFLECTED UNESCAPED" in observation


def test_run_injection_probe_detects_sql_error_signature(monkeypatch):
    def _fake(method, url, scope, tracker, *, headers=None, body=None, timeout):
        _fake.n = getattr(_fake, "n", 0) + 1
        if _fake.n == 1:
            body_text = "baseline"
        elif _fake.n == 3:  # sqli_error_probe is the 3rd variant
            body_text = "You have an error in your SQL syntax near ''"
        else:
            body_text = "normal page"
        resp = RawResponse(status=200, headers={}, body=body_text.encode("utf-8"))
        log = RequestLogEntry(method=method, url=url, status=200, note=body_text[:50])
        return resp, None, None, log

    monkeypatch.setattr(injection, "send_request", _fake)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x?id=1", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=5
    )

    assert "DB ERROR SIGNATURE MATCHED" in observation


def test_run_injection_probe_detects_boolean_based_signal(monkeypatch):
    def _fake(method, url, scope, tracker, *, headers=None, body=None, timeout):
        _fake.n = getattr(_fake, "n", 0) + 1
        if _fake.n == 1:  # baseline
            body_text = "x" * 100
        elif _fake.n == 4:  # sqli_true_probe
            body_text = "x" * 100
        elif _fake.n == 5:  # sqli_false_probe
            body_text = "no results found"
        else:
            body_text = "x" * 100
        resp = RawResponse(status=200, headers={}, body=body_text.encode("utf-8"))
        log = RequestLogEntry(method=method, url=url, status=200, note=body_text[:50])
        return resp, None, None, log

    monkeypatch.setattr(injection, "send_request", _fake)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x?id=1", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=5
    )

    assert "POSSIBLE BOOLEAN-BASED SQLI" in observation


def test_run_injection_probe_stops_early_on_block(monkeypatch):
    def _fake(method, url, scope, tracker, *, headers=None, body=None, timeout):
        _fake.n = getattr(_fake, "n", 0) + 1
        resp = RawResponse(status=429, headers={}, body=b"slow down")
        log = RequestLogEntry(method=method, url=url, status=429, note="blocked: rate_limited_429")
        if _fake.n == 2:
            return resp, None, "rate_limited_429", log
        return resp, None, None, log

    monkeypatch.setattr(injection, "send_request", _fake)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x?id=1", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=5
    )

    assert block_reason == "rate_limited_429"
    assert len(logs) == 2  # stopped after the 2nd sub-request, didn't send the rest


def test_run_injection_probe_respects_remaining_requests_budget(monkeypatch):
    calls = {"n": 0}

    def _fake(method, url, scope, tracker, *, headers=None, body=None, timeout):
        calls["n"] += 1
        resp = RawResponse(status=200, headers={}, body=b"ok")
        log = RequestLogEntry(method=method, url=url, status=200, note="ok")
        return resp, None, None, log

    monkeypatch.setattr(injection, "send_request", _fake)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x?id=1", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=2
    )

    assert calls["n"] == 2
    assert len(logs) == 2


def test_run_injection_probe_zero_budget_sends_nothing(monkeypatch):
    def _fail(*a, **k):
        raise AssertionError("should not send any request with a zero budget")

    monkeypatch.setattr(injection, "send_request", _fail)
    scope = Scope(domains=["*.example.com"])

    observation, block_reason, logs = injection.run_injection_probe(
        "https://api.example.com/x?id=1", "GET", "id", scope, BlockTracker(), timeout=5, remaining_requests=0
    )

    assert observation.startswith("ERROR")
    assert logs == []
