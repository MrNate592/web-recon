"""Stage 4 (partial): passive historical endpoint discovery (gau).

Pulls URLs that third-party archives (Wayback Machine, Common Crawl, OTX,
urlscan.io) have ever recorded for each in-scope host, via `gau`
(getallurls). Unlike every other endpoint-producing stage, this one never
sends a single request to the target itself -- it only asks archive
providers about the target -- so it can surface old API versions,
deprecated paths, or forgotten endpoints that the live crawl (katana)
can't find because nothing currently links to them, without adding any
footprint on the target.

Because no request reaches the target, a target-side block (WAF/rate
limit) is irrelevant here: this stage doesn't consult BlockTracker and
never calls detect_block -- there's no live response to read a signal
from, and no reason to withhold an archive lookup just because the target
is actively blocking other stages. It still respects the shared RunBudget
(wall-clock and host caps) since a very large target can make gau itself
slow and memory-hungry.

Batches all in-scope hosts into one invocation via stdin (same pattern as
subfinder/httpx/naabu). gau's output is one bare URL per line (plain
text, not JSON) -- different from every other tool this project shells
out to, so there's no structured parse failure to report: a line either
looks like a URL or it's silently skipped.

Note: gau's exact flag names (`--threads`, `--subs`, `--blacklist`) and
whether some providers (urlscan in particular) need API keys configured
to return results aren't verified against a live install. Check `gau
--version` / a real run's output on the Linux VM before trusting this
blindly for a specific target.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlparse

from .config import CONFIG
from .models import Endpoint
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


def _parse_gau_line(line: str) -> Endpoint | None:
    url = line.strip()
    if not url.startswith(("http://", "https://")):
        return None
    return Endpoint(
        url=url,
        method="GET",
        params=_extract_params(url),
        auth_required=None,
        source="historical",
    )


def _load_fixture() -> list[str]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "historical_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def discover_historical(
    host_names: list[str],
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
) -> list[Endpoint]:
    if CONFIG.dry_run:
        endpoints = [_parse_gau_line(u) for u in _load_fixture()]
        return [e for e in endpoints if e and (urlparse(e.url).hostname or "") in host_names]

    if not binary_available(CONFIG.gau_bin):
        errors.append(f"{CONFIG.gau_bin!r} not on PATH -- skipped historical endpoint discovery")
        return []
    if not verify_tool_signature(CONFIG.gau_bin, ["gau"], version_flag="--version"):
        errors.append(
            f"the {CONFIG.gau_bin!r} on PATH doesn't look like gau -- set "
            "WEBRECON_GAU_BIN to the full path of the real binary -- "
            "skipped historical endpoint discovery"
        )
        return []

    in_scope: list[str] = []
    for name in host_names:
        try:
            budget.charge_host(name)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if scope.is_domain_in_scope(name) or scope.is_ip_in_scope(name):
            in_scope.append(name)

    if not in_scope:
        return []

    hard_timeout = CONFIG.historical_timeout_sec
    say(
        f"pulling archived URLs for {len(in_scope)} host(s) with gau "
        f"(hard-killed at {hard_timeout}s)..."
    )
    cmd = harden_with_os_timeout(
        [CONFIG.gau_bin, "--threads", str(CONFIG.historical_concurrency)],
        hard_timeout,
    )

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        errors.append(f"could not start gau: {exc}")
        return []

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
        proc.stdin.write("\n".join(in_scope))
        proc.stdin.close()
    except BrokenPipeError:
        pass

    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    per_host_counts: dict[str, int] = {}
    start = time.time()
    last_report = start
    stop_reason = None
    python_side_deadline = hard_timeout + 30

    for line in proc.stdout:
        ep = _parse_gau_line(line)
        if ep is None or ep.url in seen or not scope.is_url_in_scope(ep.url):
            continue
        host = urlparse(ep.url).hostname or ""
        if per_host_counts.get(host, 0) >= CONFIG.historical_max_urls_per_host:
            continue

        seen.add(ep.url)
        per_host_counts[host] = per_host_counts.get(host, 0) + 1
        endpoints.append(ep)

        now = time.time()
        if now - last_report >= 15:
            say(f"gau pulling archives -- {len(endpoints)} URL(s) found so far ({now - start:.0f}s)...")
            last_report = now
        if now - start > python_side_deadline:
            stop_reason = "python_deadline"
            break
        if len(endpoints) >= CONFIG.max_endpoints_total:
            stop_reason = "endpoint_cap"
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

    if stop_reason == "python_deadline":
        errors.append(
            f"gau exceeded {python_side_deadline}s in our own read loop and was stopped -- "
            "the 'timeout' coreutil wrapper should have caught this sooner; check it's on PATH"
        )
    elif stop_reason == "endpoint_cap":
        errors.append(
            f"endpoint cap of {CONFIG.max_endpoints_total} reached -- "
            "stopped historical endpoint discovery early"
        )
    elif proc.returncode in (124, 137):
        errors.append(
            f"gau hit the {hard_timeout}s hard time limit and was killed "
            "(kept partial results found before then)"
        )
    elif proc.returncode not in (0, None):
        errors.append(f"gau exited {proc.returncode}: {stderr_tail}")

    say(
        f"historical endpoint discovery complete: {len(endpoints)} URL(s) "
        f"found across {len(per_host_counts)} host(s)"
    )
    return endpoints
