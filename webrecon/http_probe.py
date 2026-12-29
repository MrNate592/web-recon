"""The low-level "send one real HTTP request" primitive shared by
investigate.py's `http_request` tool and injection.py's `test_injection`
tool. Deliberately its own module, not part of investigate.py: injection.py
needs this too, and investigate.py imports injection.py, so putting this
here instead of in investigate.py avoids a circular import.

Never raises -- rejection (out of scope), a malformed request, a network
failure, and a detected WAF/rate-limit block are all represented in
`send_request`'s return value instead of an exception, so the caller
decides control flow rather than this function deciding it for them.
"""

from __future__ import annotations

import re
import urllib.request
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from .backoff import BlockTracker, detect_block
from .models import RequestLogEntry
from .scope import Scope

_MAX_READ_BYTES = 1_000_000
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def extract_title(text: str) -> str | None:
    match = _TITLE_RE.search(text)
    return match.group(1).strip() if match else None


def build_request(method: str, url: str, headers: dict, body: str | None) -> urllib.request.Request:
    data = body.encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", "webrecon-investigate/0.1")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    return req


@dataclass
class RawResponse:
    status: int
    headers: dict
    body: bytes


def send_request(
    method: str,
    url: str,
    scope: Scope,
    tracker: BlockTracker,
    *,
    headers: dict | None = None,
    body: str | None = None,
    timeout: float,
) -> tuple[RawResponse | None, str | None, str | None, RequestLogEntry]:
    """Scope-checks, sends one real HTTP request (redirects never
    auto-followed), and runs the response through `detect_block`. Returns
    `(response_or_None, error_message_or_None, block_reason_or_None, log_entry)`
    -- `response` is None exactly when `error_message` is set."""
    if not scope.is_url_in_scope(url):
        return (
            None,
            "URL is out of scope. No request was sent.",
            None,
            RequestLogEntry(method=method, url=url, status=None, note="rejected: out of scope -- no request sent"),
        )

    host = urlparse(url).hostname or ""
    try:
        req = build_request(method, url, headers or {}, body)
    except ValueError as exc:
        return (
            None,
            f"could not build request: {exc}",
            None,
            RequestLogEntry(method=method, url=url, status=None, note=f"malformed request: {exc}"),
        )

    try:
        with OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_READ_BYTES)
            status = resp.status
            resp_headers = dict(resp.headers)
    except HTTPError as exc:
        try:
            raw = exc.read(_MAX_READ_BYTES)
        except Exception:
            raw = b""
        status = exc.code
        resp_headers = dict(exc.headers or {})
    except (URLError, TimeoutError, OSError) as exc:
        return (
            None,
            f"request failed: {exc}",
            None,
            RequestLogEntry(method=method, url=url, status=None, note=f"request failed: {exc}"),
        )

    body_text = raw.decode("utf-8", errors="replace")
    title = extract_title(body_text)
    block_reason = detect_block(status, resp_headers, title)
    response = RawResponse(status=status, headers=resp_headers, body=raw)

    if block_reason:
        tracker.record(host, block_reason, status)
        return (
            response,
            None,
            block_reason,
            RequestLogEntry(method=method, url=url, status=status, note=f"blocked: {block_reason}"),
        )

    log_note = body_text[:300].replace("\n", " ")
    return response, None, None, RequestLogEntry(method=method, url=url, status=status, note=log_note)
