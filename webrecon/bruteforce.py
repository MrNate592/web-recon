"""Stage 5: directory/file brute-forcing.

The noisiest stage in the spec by design -- fuzzes a wordlist against every
live, in-scope, not-already-blocked service with ffuf. One ffuf invocation
per service (ffuf only fuzzes a single `-u` target at a time, unlike
httpx/katana's multi-host batching), which cuts both ways: it means no
single run can touch multiple hosts, but it also means a block detected
mid-run can abort *that* process immediately instead of waiting for later
stages to pick up the backoff, the way fingerprint/crawl have to.

Soft-404 filtering is delegated to ffuf's own `-ac` (autocalibrate) instead
of hand-rolled the way wellknown.py does it -- ffuf already does this with
real statistical sampling, so there's no reason to reimplement it worse.

Note: ffuf's `-json` streams one JSON object per *matched* result to
stdout as it finds them (this is different from `-of json -o <file>`,
which buffers a full report to a file at the end). This parser's
field-name guesses (`url`, `status`, `host`, `input.FUZZ`) should be
checked against a live `ffuf -V` / real run's output on the Linux VM
before trusting them for a specific target.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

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


def _parse_ffuf_line(line: str, base_url: str, errors: list[str]) -> tuple[Endpoint, int] | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        errors.append(f"could not parse ffuf output line: {line[:120]!r}")
        return None

    status = int(data.get("status") or 0)
    url = data.get("url")
    if not url:
        word = (data.get("input") or {}).get("FUZZ", "")
        if not word:
            return None
        url = base_url.rstrip("/") + "/" + word

    return (
        Endpoint(
            url=url,
            method="GET",
            params=[],
            auth_required=status in (401, 403),
            source="bruteforce",
        ),
        status,
    )


def _load_fixture() -> list[dict]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "bruteforce_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _bruteforce_one(
    svc: Service,
    wordlist: Path,
    scope: Scope,
    tracker: BlockTracker,
    errors: list[str],
) -> list[Endpoint]:
    host = urlparse(svc.url).hostname or svc.host
    hard_timeout = CONFIG.bruteforce_timeout_sec
    job_duration = max(10, hard_timeout - 15)  # give ffuf a head start to self-stop

    cmd = harden_with_os_timeout(
        [
            CONFIG.ffuf_bin,
            "-u", svc.url.rstrip("/") + "/FUZZ",
            "-w", f"{wordlist}:FUZZ",
            "-ac",  # autocalibrate against soft-404s
            "-t", str(CONFIG.bruteforce_threads),
            "-rate", str(CONFIG.bruteforce_rate_limit),
            "-maxtime-job", str(job_duration),
            "-json",
            "-s",  # silent: no banner/progress noise mixed into stdout
        ],
        hard_timeout,
    )

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    except OSError as exc:
        errors.append(f"could not start ffuf for {host}: {exc}")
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

    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    start = time.time()
    last_report = start
    stopped_for_block = False

    for line in proc.stdout:
        parsed = _parse_ffuf_line(line, svc.url, errors)
        if parsed is None:
            continue
        ep, status = parsed

        reason = detect_block(status)
        if reason:
            tracker.record(host, reason, status)
            errors.append(f"{host}: looks blocked ({reason}) during brute-force -- stopped early")
            stopped_for_block = True
            break

        if ep.url not in seen and scope.is_url_in_scope(ep.url):
            seen.add(ep.url)
            endpoints.append(ep)

        now = time.time()
        if now - last_report >= 15:
            say(f"ffuf on {host}: {len(endpoints)} hit(s) so far ({now - start:.0f}s)...")
            last_report = now

    if stopped_for_block:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    stderr_thread.join(timeout=5)

    if not stopped_for_block and proc.returncode not in (0, None):
        stderr_tail = "".join(stderr_chunks)[-200:]
        if proc.returncode in (124, 137):
            errors.append(
                f"ffuf on {host} hit the {hard_timeout}s hard time limit and was killed "
                f"(kept {len(endpoints)} endpoint(s) found before then)"
            )
        else:
            errors.append(f"ffuf on {host} exited {proc.returncode}: {stderr_tail}")

    return endpoints


def brute_force(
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

    if not binary_available(CONFIG.ffuf_bin):
        errors.append(f"{CONFIG.ffuf_bin!r} not on PATH -- skipped brute-forcing")
        return []
    if not verify_tool_signature(CONFIG.ffuf_bin, ["ffuf"], version_flag="-V"):
        errors.append(f"the {CONFIG.ffuf_bin!r} on PATH doesn't look like ffuf -- skipped brute-forcing")
        return []

    wordlist = Path(CONFIG.bruteforce_wordlist)
    if not wordlist.is_file():
        errors.append(f"brute-force wordlist {str(wordlist)!r} not found -- skipped brute-forcing")
        return []

    targets: list[Service] = []
    for svc in services:
        if svc.status <= 0:
            continue
        host = urlparse(svc.url).hostname or svc.host
        try:
            budget.charge_host(host)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if tracker.should_skip(host):
            continue
        if scope.is_url_in_scope(svc.url):
            targets.append(svc)

    if not targets:
        return []

    say(f"brute-forcing {len(targets)} service(s) with ffuf ({wordlist.name}, hard-killed at {CONFIG.bruteforce_timeout_sec}s each)...")

    endpoints: list[Endpoint] = []
    for svc in targets:
        host = urlparse(svc.url).hostname or svc.host
        try:
            budget.check_time()
        except BudgetExceeded as exc:
            errors.append(f"{exc} (brute-forcing stopped early; partial results kept)")
            break
        if tracker.should_skip(host):
            continue  # a block during an earlier target this loop already gave up on this host

        endpoints.extend(_bruteforce_one(svc, wordlist, scope, tracker, errors))

        if len(endpoints) >= CONFIG.max_endpoints_total:
            errors.append(f"endpoint cap of {CONFIG.max_endpoints_total} reached -- stopped brute-forcing early")
            break

    say(f"brute-forcing complete: {len(endpoints)} endpoint(s) found")
    return endpoints
