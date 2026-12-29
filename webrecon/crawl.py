"""Stage 4 (partial): crawling.

Walks each fingerprinted service with katana to discover real endpoints,
including ones katana pulls out of JS files it crawls through (`-jc`).
Produces the `endpoints` list of the output contract.

Note: katana's JSONL field names aren't verified against a live install the
way httpx's were -- this parser's field-name guesses (`endpoint`/`url`,
`method`, `tag`) should be checked against `katana -version` / a real run's
output on the Linux VM before trusting them for a specific target.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from urllib.parse import urlparse, parse_qs

from .backoff import BlockTracker, detect_block
from .config import CONFIG
from .models import Endpoint, Service
from .progress import say
from .scope import Scope
from .toolrunner import (
    BudgetExceeded,
    RunBudget,
    binary_available,
    harden_with_os_timeout,
    verify_tool_signature,
)


def _extract_params(url: str) -> list[str]:
    return sorted(parse_qs(urlparse(url).query).keys())


def _parse_katana_line(line: str, errors: list[str]) -> Endpoint | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        errors.append(f"could not parse katana output line: {line[:120]!r}")
        return None

    url = data.get("endpoint") or data.get("url") or data.get("request", {}).get("endpoint")
    if not url:
        return None
    method = data.get("method") or data.get("request", {}).get("method") or "GET"
    referrer = data.get("source") or data.get("request", {}).get("source") or ""
    source = "js" if referrer.lower().endswith(".js") else "crawl"

    return Endpoint(
        url=url,
        method=method,
        params=_extract_params(url),
        auth_required=None,
        source=source,
    )


def _extract_status_code(line: str) -> int:
    """Separate, best-effort parse alongside `_parse_katana_line` -- katana's
    JSONL doesn't carry response headers/title the way httpx's does, so
    status code (specifically 429) is the only block signal available here."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return 0
    resp = data.get("response") or {}
    status = resp.get("status_code") or data.get("status_code") or data.get("status-code") or 0
    try:
        return int(status)
    except (TypeError, ValueError):
        return 0


def _load_fixture_lines() -> list[str]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "katana_sample.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    return [json.dumps(r) for r in records]


def crawl_endpoints(
    services: list[Service],
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
    tracker: BlockTracker,
) -> list[Endpoint]:
    if CONFIG.dry_run:
        lines = _load_fixture_lines()
        endpoints = [_parse_katana_line(l, errors) for l in lines]
        service_hosts = {s.host for s in services}
        return [e for e in endpoints if e and urlparse(e.url).hostname in service_hosts]

    if not binary_available(CONFIG.katana_bin):
        errors.append(f"{CONFIG.katana_bin!r} not on PATH -- skipped crawling")
        return []
    if not verify_tool_signature(CONFIG.katana_bin, ["projectdiscovery", "katana version"]):
        errors.append(
            f"the {CONFIG.katana_bin!r} on PATH doesn't look like ProjectDiscovery's "
            "katana -- set WEBRECON_KATANA_BIN to the full path of the real binary "
            "(commonly ~/go/bin/katana) -- skipped crawling"
        )
        return []

    seeds: list[str] = []
    for svc in services:
        if svc.status <= 0:
            continue  # httpx couldn't actually reach this one, nothing to crawl
        host = urlparse(svc.url).hostname or svc.host
        try:
            budget.charge_host(host)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if tracker.should_skip(host):
            continue
        if scope.is_url_in_scope(svc.url):
            seeds.append(svc.url)

    if not seeds:
        return []

    hard_timeout = CONFIG.crawl_timeout_sec
    soft_duration = max(20, hard_timeout - 30)  # give katana a head start to self-stop
    say(
        f"crawling {len(seeds)} live service(s) with katana "
        f"(depth={CONFIG.crawl_depth}, hard-killed at {hard_timeout}s)..."
    )
    katana_cmd = [
        CONFIG.katana_bin,
        "-silent",
        "-jsonl",
        "-depth",
        str(CONFIG.crawl_depth),
        "-jc",  # parse JS files for endpoints
        "-kf",
        "all",  # robots.txt + sitemap.xml -- katana takes one value, not a list
        "-timeout",
        "10",
        "-concurrency",
        str(CONFIG.crawl_concurrency),
        "-parallelism",
        str(CONFIG.crawl_parallelism),
        "-rate-limit",
        str(CONFIG.crawl_rate_limit),
        "-crawl-duration",
        f"{soft_duration}s",
    ]
    # `-crawl-duration` is a cooperative limit inside katana itself -- it can
    # fail to actually stop things in time. The `timeout` coreutil below is
    # an independent process whose only job is to enforce `hard_timeout`
    # regardless of what katana or our own Python scheduling is doing, so
    # it's the real backstop.
    cmd = harden_with_os_timeout(katana_cmd, hard_timeout)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # line-buffered
        )
    except OSError as exc:
        errors.append(f"could not start katana: {exc}")
        return []

    # Drain stderr concurrently in a background thread -- `-silent` keeps it
    # near-empty in practice, but leaving it unread risks a classic pipe
    # deadlock (katana blocks writing to a full stderr pipe, which then
    # blocks it from producing more stdout) if it ever logs more than
    # expected.
    stderr_chunks: list[str] = []

    def _drain_stderr() -> None:
        try:
            for chunk in proc.stderr:
                stderr_chunks.append(chunk)
        except Exception:
            pass

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    try:
        proc.stdin.write("\n".join(seeds))
        proc.stdin.close()
    except BrokenPipeError:
        pass  # katana already exited; whatever it flushed is still readable below

    # Stream and parse line-by-line instead of buffering the whole output:
    # a wide crawl (especially with -jc pulling endpoint-looking strings out
    # of JS) can produce far more JSONL than fits in memory as one decoded
    # string -- capture_output=True did exactly that and hit a MemoryError.
    # Streaming also lets max_endpoints_total actually cut the crawl short
    # instead of only being checked after everything was already collected.
    seen: set[str] = set()
    endpoints: list[Endpoint] = []
    blocked_hosts_noted: set[str] = set()
    start = time.time()
    last_report = start
    stop_reason = None
    python_side_deadline = hard_timeout + 30  # margin beyond the OS `timeout` wrapper

    for line in proc.stdout:
        ep = _parse_katana_line(line, errors)
        if ep and ep.url not in seen and scope.is_url_in_scope(ep.url):
            seen.add(ep.url)
            endpoints.append(ep)

        if ep:
            status = _extract_status_code(line)
            reason = detect_block(status)
            if reason:
                host = urlparse(ep.url).hostname or ""
                tracker.record(host, reason, status)
                if host not in blocked_hosts_noted:
                    blocked_hosts_noted.add(host)
                    errors.append(f"{host}: looks blocked ({reason}) during crawl")

        now = time.time()
        if now - last_report >= 15:
            say(f"katana crawling -- {len(endpoints)} endpoint(s) found so far ({now - start:.0f}s)...")
            last_report = now

        if len(endpoints) >= CONFIG.max_endpoints_total:
            stop_reason = "cap"
            break
        if now - start > python_side_deadline:
            stop_reason = "python_deadline"
            break

    if stop_reason is not None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    stderr_thread.join(timeout=5)
    stderr_tail = "".join(stderr_chunks)[-300:]

    if stop_reason == "cap":
        errors.append(f"endpoint cap of {CONFIG.max_endpoints_total} reached -- stopped crawl early")
    elif stop_reason == "python_deadline":
        errors.append(
            f"katana exceeded {python_side_deadline}s in our own read loop and was stopped -- "
            "the 'timeout' coreutil wrapper should have caught this sooner; check it's on PATH"
        )
    elif proc.returncode in (124, 137):
        errors.append(
            f"katana hit the {hard_timeout}s hard time limit and was killed "
            f"(kept {len(endpoints)} endpoint(s) found before then)"
        )
    elif proc.returncode not in (0, None):
        errors.append(f"katana exited {proc.returncode}: {stderr_tail}")

    say(f"crawl complete: {len(endpoints)} endpoint(s) found")
    return endpoints
