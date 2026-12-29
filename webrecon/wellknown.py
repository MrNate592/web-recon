"""Stage 4 (partial): well-known paths and API-spec checks.

robots.txt, sitemap.xml, .well-known/, and common swagger/openapi/GraphQL
locations -- a handful of plain HTTP GETs against hosts already
fingerprinted, no new tool dependency. Produces more of the `endpoints`
list of the output contract.

Soft-404 calibration: many sites return 200 (or a consistent redirect) with
an identical generic page for *any* unknown path. Without checking that,
every probe here would look like a hit. Each host gets a baseline request
to a random nonexistent path first; a probe only counts as present if its
status differs from the baseline, or its body size differs meaningfully
when the status matches.

Content validation, on top of that: status/length differing from the
baseline only proves *something distinct* lives at that path -- not that
it's actually the OpenAPI/Swagger/GraphQL thing its name suggests. A
custom 200 route, a login redirect that happens to return 200, or a
framework's generic "not configured" stub at /openapi.json would all pass
the soft-404 check while being a false positive for "API spec exposed".
For the subset of paths in `_CONTENT_MARKERS`, a hit also has to contain
a marker word (e.g. "openapi"/"swagger") in its body before it counts.
"""

from __future__ import annotations

import json
import secrets
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import NamedTuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from .backoff import BlockTracker, detect_block
from .config import CONFIG
from .models import Endpoint, Service
from .progress import say
from .scope import Scope
from .toolrunner import BudgetExceeded, RunBudget

_WELL_KNOWN_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.well-known/openapi.yaml",
    "/.well-known/openapi.json",
    "/swagger.json",
    "/swagger/index.html",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/api/swagger.json",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/v2/api-docs",
    "/graphql",
    "/graphiql",
]

_MAX_READ_BYTES = 1_000_000
_MAX_BODY_CHARS_FOR_CONTENT_CHECK = 4000

# Paths where "the status/length differ from baseline" isn't enough proof --
# a hit also has to contain one of these (case-insensitive) in its body.
# Paths not listed here (robots.txt, sitemap.xml, security.txt) keep the
# plain soft-404 check only; a generic text file has no comparable "does
# this content actually look right" signal to check.
_API_SPEC_MARKERS = ("openapi", "swagger")
_SWAGGER_UI_MARKERS = ("swagger-ui", "swagger")
_CONTENT_MARKERS: dict[str, tuple[str, ...]] = {
    "/.well-known/openapi.yaml": _API_SPEC_MARKERS,
    "/.well-known/openapi.json": _API_SPEC_MARKERS,
    "/swagger.json": _API_SPEC_MARKERS,
    "/api/swagger.json": _API_SPEC_MARKERS,
    "/openapi.json": _API_SPEC_MARKERS,
    "/openapi.yaml": _API_SPEC_MARKERS,
    "/api-docs": _API_SPEC_MARKERS,
    "/v2/api-docs": _API_SPEC_MARKERS,
    "/swagger/index.html": _SWAGGER_UI_MARKERS,
    "/swagger-ui.html": _SWAGGER_UI_MARKERS,
    "/swagger-ui/": _SWAGGER_UI_MARKERS,
    "/graphql": ("graphql",),
    "/graphiql": ("graphiql",),
}


class FetchResult(NamedTuple):
    status: int
    length: int
    headers: dict[str, str]
    body: str = ""


def _fetch(url: str, timeout: float) -> FetchResult | None:
    """Returns the status/body-length/headers/body-excerpt, or None on a
    network-level failure (not a response at all, so nothing to compare)."""
    req = urllib.request.Request(url, headers={"User-Agent": "webrecon/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_READ_BYTES)
            body = raw[:_MAX_BODY_CHARS_FOR_CONTENT_CHECK].decode("utf-8", errors="replace")
            return FetchResult(resp.status, len(raw), dict(resp.headers), body)
    except HTTPError as exc:
        try:
            raw = exc.read(_MAX_READ_BYTES)
        except Exception:
            raw = b""
        body = raw[:_MAX_BODY_CHARS_FOR_CONTENT_CHECK].decode("utf-8", errors="replace")
        return FetchResult(exc.code, len(raw), dict(exc.headers or {}), body)
    except (URLError, TimeoutError, OSError):
        return None


def _content_confirms(path: str, body: str) -> bool:
    markers = _CONTENT_MARKERS.get(path)
    if markers is None:
        return True  # no content check defined for this path -- soft-404 status/length alone decides
    body_lower = body.lower()
    return any(marker in body_lower for marker in markers)


def _calibrate(base_url: str, timeout: float) -> FetchResult | None:
    probe_path = f"/__webrecon_nonexistent_{secrets.token_hex(6)}__"
    return _fetch(base_url.rstrip("/") + probe_path, timeout)


def _looks_present(result, baseline) -> bool:
    if result is None:
        return False
    if baseline is None:
        return result[0] < 400
    status, length = result[0], result[1]
    base_status, base_length = baseline[0], baseline[1]
    if status != base_status:
        return True
    if status >= 400:
        return False
    if base_length == 0:
        return length > 0
    return abs(length - base_length) / base_length > 0.05


def _load_fixture() -> list[dict]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "wellknown_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def probe_well_known(
    services: list[Service],
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
    tracker: BlockTracker,
) -> list[Endpoint]:
    if CONFIG.dry_run:
        service_hosts = {s.host for s in services}
        return [
            Endpoint(**e)
            for e in _load_fixture()
            if urlparse(e["url"]).hostname in service_hosts
        ]

    live = [s for s in services if s.status > 0]
    if not live:
        return []

    in_scope: list[Service] = []
    for svc in live:
        host = urlparse(svc.url).hostname or svc.host
        try:
            budget.charge_host(host)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if tracker.should_skip(host):
            continue
        if scope.is_url_in_scope(svc.url):
            in_scope.append(svc)

    if not in_scope:
        return []

    timeout = CONFIG.wellknown_timeout_sec
    concurrency = CONFIG.wellknown_concurrency
    say(f"checking well-known/API-spec paths on {len(in_scope)} service(s)...")

    endpoints: list[Endpoint] = []
    checked = 0
    last_report = time.time()

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        # Calibrate every host's soft-404 baseline concurrently -- each
        # call is bounded by `timeout`, so this phase can't run long. A
        # calibration probe that itself looks like a block means the host
        # is already defended against us; skip its 16 path probes rather
        # than confirming the block sixteen more times.
        baseline_futures = {pool.submit(_calibrate, svc.url, timeout): svc for svc in in_scope}
        baselines: dict[str, FetchResult | None] = {}
        blocked_hosts: set[str] = set()
        for fut in as_completed(baseline_futures):
            svc = baseline_futures[fut]
            result = fut.result()
            baselines[svc.url] = result
            if result is not None:
                reason = detect_block(result.status, result.headers)
                if reason:
                    tracker.record(svc.host, reason, result.status)
                    blocked_hosts.add(svc.host)

        probe_targets = [svc for svc in in_scope if svc.host not in blocked_hosts]
        if blocked_hosts:
            errors.append(
                f"{len(blocked_hosts)} host(s) looked blocked during well-known calibration "
                f"-- skipped their path probes: {', '.join(sorted(blocked_hosts))}"
            )
        if not probe_targets:
            say("well-known/API-spec checks: every service was blocked at calibration, nothing to probe")
            return endpoints

        total_probes = len(probe_targets) * len(_WELL_KNOWN_PATHS)
        say(f"probing {len(probe_targets)} service(s) with {total_probes} probe(s), concurrency={concurrency}...")

        probe_futures = {
            pool.submit(_fetch, svc.url.rstrip("/") + path, timeout): (svc, path)
            for svc in probe_targets
            for path in _WELL_KNOWN_PATHS
        }

        for fut in as_completed(probe_futures):
            svc, path = probe_futures[fut]
            url = svc.url.rstrip("/") + path
            result = fut.result()
            checked += 1

            if result is not None:
                reason = detect_block(result.status, result.headers)
                if reason:
                    tracker.record(svc.host, reason, result.status)

            now = time.time()
            if now - last_report > 15:
                say(f"well-known/API-spec checks: {checked}/{total_probes} probe(s) done, {len(endpoints)} hit(s) so far")
                last_report = now
                try:
                    budget.check_time()
                except BudgetExceeded as exc:
                    errors.append(f"{exc} (well-known checks stopped early; partial results kept)")
                    break

            if not _looks_present(result, baselines.get(svc.url)):
                continue
            if not _content_confirms(path, result.body):
                continue
            status = result[0]
            endpoints.append(
                Endpoint(
                    url=url,
                    method="GET",
                    params=[],
                    auth_required=status in (401, 403),
                    source="spec",
                )
            )

    say(f"well-known/API-spec checks complete: {len(endpoints)} hit(s) out of {checked} probe(s)")
    return endpoints
