import io
from urllib.error import HTTPError

import webrecon.http_probe as http_probe
from webrecon.backoff import BlockTracker
from webrecon.scope import Scope


def test_send_request_rejects_out_of_scope_url_without_network(monkeypatch):
    def _fail(*a, **k):
        raise AssertionError("no request should be sent for an out-of-scope URL")

    monkeypatch.setattr(http_probe.OPENER, "open", _fail)
    scope = Scope(domains=["*.example.com"])

    resp, error, block_reason, log = http_probe.send_request(
        "GET", "https://evil.org/", scope, BlockTracker(), timeout=5
    )

    assert resp is None
    assert error == "URL is out of scope. No request was sent."
    assert block_reason is None
    assert log.status is None
    assert "out of scope" in log.note


class _FakeHTTPResponse:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self._body = body

    def read(self, n):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_send_request_returns_response_on_success(monkeypatch):
    monkeypatch.setattr(
        http_probe.OPENER, "open", lambda req, timeout: _FakeHTTPResponse(200, {"Content-Type": "text/html"}, b"<html>hi</html>")
    )
    scope = Scope(domains=["*.example.com"])

    resp, error, block_reason, log = http_probe.send_request(
        "GET", "https://api.example.com/", scope, BlockTracker(), timeout=5
    )

    assert error is None
    assert block_reason is None
    assert resp.status == 200
    assert resp.body == b"<html>hi</html>"
    assert log.status == 200


def test_send_request_handles_http_error(monkeypatch):
    def _raise(req, timeout):
        raise HTTPError(req.full_url, 404, "Not Found", {"Content-Type": "text/plain"}, io.BytesIO(b"nope"))

    monkeypatch.setattr(http_probe.OPENER, "open", _raise)
    scope = Scope(domains=["*.example.com"])

    resp, error, block_reason, log = http_probe.send_request(
        "GET", "https://api.example.com/missing", scope, BlockTracker(), timeout=5
    )

    assert error is None
    assert resp.status == 404
    assert resp.body == b"nope"
    assert log.status == 404


def test_send_request_detects_block_and_records_on_tracker(monkeypatch):
    monkeypatch.setattr(
        http_probe.OPENER, "open", lambda req, timeout: _FakeHTTPResponse(429, {}, b"slow down")
    )
    scope = Scope(domains=["*.example.com"])
    tracker = BlockTracker(give_up_after=1)

    resp, error, block_reason, log = http_probe.send_request(
        "GET", "https://api.example.com/", scope, tracker, timeout=5
    )

    assert error is None
    assert block_reason == "rate_limited_429"
    assert resp.status == 429
    assert "blocked" in log.note
    assert tracker.should_skip("api.example.com") is True
