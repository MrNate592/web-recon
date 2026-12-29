"""Stage 3: service and web fingerprinting.

Batches in-scope, non-wildcard hosts into a single httpx run and parses its
JSON lines into `Service` records. The parser is shared between real and
--dry-run paths so dry-run actually exercises the same code, not a shortcut
around it.

Note: httpx's JSON field names have drifted across versions. This parser
covers the common ones defensively; verify against `httpx -version` on the
Linux VM before relying on `tech`/`tls` fields for a specific target.
"""

from __future__ import annotations

import json
import subprocess

from .backoff import BlockTracker, detect_block
from .config import CONFIG
from .models import Service, TechItem
from .progress import Heartbeat, say
from .scope import Scope
from .toolrunner import BudgetExceeded, RunBudget, binary_available, verify_tool_signature


def _parse_tech(raw: list[str]) -> list[TechItem]:
    items = []
    for entry in raw or []:
        if ":" in entry:
            name, _, version = entry.rpartition(":")
            items.append(TechItem(name=name, version=version or None))
        else:
            items.append(TechItem(name=entry))
    return items


def _parse_httpx_line(line: str, errors: list[str]) -> Service | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        errors.append(f"could not parse httpx output line: {line[:120]!r}")
        return None

    host = data.get("host") or data.get("input") or ""
    url = data.get("url") or data.get("input") or host
    status = data.get("status_code") or data.get("status-code") or 0
    tls = data.get("tls") or data.get("tls_grab") or None

    return Service(
        host=host,
        url=url,
        status=int(status) if status else 0,
        title=data.get("title"),
        tech=_parse_tech(data.get("tech", [])),
        headers=data.get("header", {}) or {},
        tls=tls,
        redirect_chain=data.get("chain_status_codes", []) or [],
        source="httpx",
    )


def _load_fixture_lines() -> list[str]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "httpx_sample.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    return [json.dumps(r) for r in records]


def _detect_and_record_blocks(
    services: list[Service], tracker: BlockTracker, errors: list[str]
) -> None:
    for svc in services:
        reason = detect_block(svc.status, svc.headers, svc.title)
        if reason:
            tracker.record(svc.host, reason, svc.status)
            errors.append(f"{svc.host}: looks blocked ({reason}) -- will be skipped in later stages")


def probe_services(
    host_names: list[str],
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
    tracker: BlockTracker,
) -> list[Service]:
    if CONFIG.dry_run:
        lines = _load_fixture_lines()
        services = [_parse_httpx_line(l, errors) for l in lines]
        services = [s for s in services if s and s.host in host_names]
        _detect_and_record_blocks(services, tracker, errors)
        return services

    if not binary_available(CONFIG.httpx_bin):
        errors.append(f"{CONFIG.httpx_bin!r} not on PATH -- skipped fingerprinting")
        return []
    if not verify_tool_signature(CONFIG.httpx_bin, ["projectdiscovery", "httpx version"]):
        errors.append(
            f"the {CONFIG.httpx_bin!r} on PATH doesn't look like ProjectDiscovery's "
            "httpx (got no 'projectdiscovery'/'httpx version' in `-version` output) "
            "-- likely shadowed by another tool of the same name (e.g. the Python "
            "`httpx` HTTP client pulled in by the anthropic SDK). Set "
            "WEBRECON_HTTPX_BIN to the full path of the real binary (commonly "
            "~/go/bin/httpx) -- skipped fingerprinting"
        )
        return []

    in_scope: list[str] = []
    for name in host_names:
        try:
            budget.charge_host(name)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if tracker.should_skip(name):
            continue
        if scope.is_domain_in_scope(name) or scope.is_ip_in_scope(name):
            in_scope.append(name)

    if not in_scope:
        return []

    say(f"fingerprinting {len(in_scope)} host(s) with httpx...")
    cmd = [
        CONFIG.httpx_bin,
        "-silent",
        "-json",
        "-title",
        "-status-code",
        "-tech-detect",
        "-tls-grab",
        "-follow-redirects",
        "-timeout",
        "10",
    ]
    try:
        with Heartbeat(f"httpx fingerprinting {len(in_scope)} host(s)"):
            proc = subprocess.run(
                cmd,
                input="\n".join(in_scope),
                capture_output=True,
                text=True,
                timeout=CONFIG.tool_timeout_sec,
            )
    except subprocess.TimeoutExpired:
        errors.append("httpx timed out")
        return []

    if proc.returncode != 0 and not proc.stdout:
        errors.append(f"httpx exited {proc.returncode}: {proc.stderr[:200]}")
        return []

    services = [_parse_httpx_line(l, errors) for l in proc.stdout.splitlines()]
    services = [s for s in services if s]
    _detect_and_record_blocks(services, tracker, errors)
    say(f"fingerprinting complete: {len(services)} service(s) responded")
    return services
