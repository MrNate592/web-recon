"""Deterministic XSS/SQLi injection probes, available to investigate.py's
agentic loop as the `test_injection` tool.

Why deterministic code instead of letting the model free-hand crafted
payloads via `http_request`: the rest of this codebase already treats
"compare against a calibrated baseline, don't just eyeball one response"
as the right way to detect this kind of signal -- soft-404 calibration in
wellknown.py and WAF detection in backoff.py both diff/pattern-match in
code rather than leaving it to judgment alone. A model reading one raw
response text has to notice reflection/error-pattern/boolean-mismatch
signals itself, with nothing to diff against. This module does that
diffing/pattern-matching as code and hands the model a structured result
to interpret instead.

Safety posture, beyond what `http_probe.send_request` itself already
enforces (scope check, no auto-follow redirects, WAF/block detection):
- GET and POST only -- PUT/PATCH/DELETE are rejected before any request
  is sent, since they're near-certainly state-changing by HTTP semantics
  and this tool's whole point is read-only signal detection.
- Every sub-request this makes goes through the same scope-check and
  block-detection as `http_request`, and counts against the same
  per-lead request budget (`remaining_requests`) -- not a free or
  uncounted way to send requests.
- A block detected on ANY sub-request stops the probe immediately and
  returns whatever partial results were gathered -- same "back off, don't
  push through" posture as the rest of the pipeline.
- Canary tokens are randomly generated per call (`secrets.token_hex`),
  not a fixed, guessable string like `' OR '1'='1` -- this both avoids
  tripping a generic WAF's SQLi/XSS signature rules (which commonly
  pattern-match exactly that literal) and makes a "found this payload
  unescaped" result attributable to this specific call, not a coincidence
  or cached response.
- This only detects *signals* (unescaped reflection, a DB error
  signature, a boolean-response-shape mismatch) -- it never confirms a
  finding on its own. The calling model still decides, and must still
  cite evidence in its own verdict, exactly as with `http_request`.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .backoff import BlockTracker
from .http_probe import send_request
from .models import RequestLogEntry
from .scope import Scope

_ALLOWED_METHODS = {"GET", "POST"}

_SQL_ERROR_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"sql syntax.*mysql",
        r"warning.*mysqli?_",
        r"unclosed quotation mark after the character string",
        r"quoted string not properly terminated",
        r"pg_query\(\)",
        r"postgresql.*error",
        r"sqlite3?\.operationalerror",
        r"ora-\d{5}",
        r"microsoft ole db provider for sql server",
        r"you have an error in your sql syntax",
        r"odbc sql server driver",
    )
]


@dataclass
class _SubResult:
    label: str
    status: int | None = None
    body_len: int | None = None
    body_text: str = ""
    headers: dict = field(default_factory=dict)


def _set_param(url: str, method: str, param: str, body: str | None, value: str) -> tuple[str, str | None]:
    """Returns `(new_url, new_body)` with `param` set to `value` -- in the
    query string for GET, or in a urlencoded form body for POST. Other
    params are preserved; if `param` isn't already present, it's added."""
    if method == "GET":
        parts = urlsplit(url)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        q[param] = value
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment)), body
    q = dict(parse_qsl(body or "", keep_blank_values=True))
    q[param] = value
    return url, urlencode(q)


def _sql_error_signal(body_text: str) -> str | None:
    for pattern in _SQL_ERROR_PATTERNS:
        if pattern.search(body_text):
            return pattern.pattern
    return None


def run_injection_probe(
    url: str,
    method: str,
    param: str,
    scope: Scope,
    tracker: BlockTracker,
    *,
    body: str | None = None,
    timeout: float,
    remaining_requests: int,
) -> tuple[str, str | None, list[RequestLogEntry]]:
    """Sends a baseline request plus up to 4 crafted XSS/SQLi variants for
    one `param` on `url`, stopping early on a detected block or once
    `remaining_requests` sub-requests have been sent. Returns
    `(observation_text_for_the_model, block_reason_or_None, every_RequestLogEntry_actually_sent)`."""
    method = method.upper()
    if method not in _ALLOWED_METHODS:
        return (
            f"ERROR: test_injection only supports GET/POST (got {method!r}) -- "
            "PUT/PATCH/DELETE are rejected, since this tool is for read-only signal "
            "detection, not state changes.",
            None,
            [],
        )
    if not url or not param:
        return "ERROR: both url and param are required.", None, []

    token = secrets.token_hex(6)
    xss_payload = f'<wr{token}>"\'</wr{token}>'
    # Token-based tautologies, not the textbook ' OR '1'='1 -- avoids
    # tripping a generic WAF's literal SQLi signature, and keeps the
    # canary unique to this call.
    variants = [
        ("baseline", None),
        ("xss_probe", xss_payload),
        ("sqli_error_probe", "'"),
        ("sqli_true_probe", f"' OR '{token}'='{token}"),
        ("sqli_false_probe", f"' AND '{token}'='nope"),
    ]

    logs: list[RequestLogEntry] = []
    results: dict[str, _SubResult] = {}

    for label, payload in variants:
        if len(logs) >= remaining_requests:
            break

        probe_url, probe_body = (url, body) if payload is None else _set_param(url, method, param, body, payload)
        req_headers = {"Content-Type": "application/x-www-form-urlencoded"} if method == "POST" else None

        resp, error, block_reason, log_entry = send_request(
            method, probe_url, scope, tracker, headers=req_headers, body=probe_body, timeout=timeout
        )
        logs.append(log_entry)

        if error:
            results[label] = _SubResult(label)
            continue

        body_text = resp.body.decode("utf-8", errors="replace")
        results[label] = _SubResult(label, resp.status, len(body_text), body_text, resp.headers)

        if block_reason:
            return (
                f"status={resp.status}\nBLOCK DETECTED ({block_reason}) -- "
                "injection probe stopped after partial results.",
                block_reason,
                logs,
            )

    if not results:
        return "ERROR: no requests could be sent (request budget already exhausted).", None, logs

    lines: list[str] = []
    baseline = results.get("baseline")
    if baseline:
        lines.append(f"baseline: status={baseline.status} len={baseline.body_len}")

    xss = results.get("xss_probe")
    if xss and xss.body_text:
        content_type = xss.headers.get("Content-Type", "?")
        if xss_payload in xss.body_text:
            lines.append(
                f"xss_probe: status={xss.status} content_type={content_type} -- "
                "REFLECTED UNESCAPED (payload found verbatim in response body)"
            )
        elif token in xss.body_text:
            lines.append(
                f"xss_probe: status={xss.status} content_type={content_type} -- "
                "reflected but appears escaped/encoded (raw payload not found verbatim)"
            )
        else:
            lines.append(f"xss_probe: status={xss.status} len={xss.body_len} -- no reflection detected")

    err = results.get("sqli_error_probe")
    if err and err.body_text:
        match = _sql_error_signal(err.body_text)
        if match:
            lines.append(f"sqli_error_probe: status={err.status} -- DB ERROR SIGNATURE MATCHED ({match!r})")
        else:
            lines.append(f"sqli_error_probe: status={err.status} len={err.body_len} -- no DB error signature found")

    true_r, false_r = results.get("sqli_true_probe"), results.get("sqli_false_probe")
    if baseline and true_r and false_r and true_r.body_text and false_r.body_text:
        tolerance = max(20, baseline.body_len * 0.05)
        true_matches_baseline = true_r.status == baseline.status and abs(true_r.body_len - baseline.body_len) < tolerance
        false_matches_baseline = false_r.status == baseline.status and abs(false_r.body_len - baseline.body_len) < tolerance
        if true_matches_baseline and not false_matches_baseline:
            lines.append(
                f"boolean probes: true-condition matches baseline (status={true_r.status} len={true_r.body_len}), "
                f"false-condition differs (status={false_r.status} len={false_r.body_len}) -- "
                "POSSIBLE BOOLEAN-BASED SQLI"
            )
        else:
            lines.append(
                f"boolean probes: true=status={true_r.status}/len={true_r.body_len}, "
                f"false=status={false_r.status}/len={false_r.body_len} -- no clear boolean-based signal"
            )

    return "\n".join(lines), None, logs
