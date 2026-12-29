"""Stage 2c: broader external discovery (uncover).

ProjectDiscovery's `uncover` aggregates several internet-wide search
engines (Shodan, Censys, FOFA, ZoomEye, Netlas, Hunter.how, and others --
several with usable free tiers) behind one CLI, querying them about each
in-scope apex domain instead of the target itself. Like historical.py,
this is a passive external-data-source stage: it never sends a request to
the target, only to third-party search-engine APIs, so it doesn't consult
BlockTracker and never calls detect_block.

Unlike every other discovery source in this pipeline, uncover's hits can
include hosts/IPs that subfinder + DNS + crt.sh never surface at all --
services indexed by IP with no matching DNS record, or on subdomains that
never appeared in a certificate -- and the hit itself often already
carries an open port, which becomes new Host/Host.ports data directly
rather than something naabu has to go find.

Every hit is still filtered through Scope before being kept: a Shodan-like
search for a domain name can resurface unrelated noise (shared-hosting
neighbours, coincidental text matches, decommissioned infra), so "uncover
returned it" is never treated as "it's in scope" on its own.

Note: which engines uncover actually queries, and whether results come
back at all, depends entirely on what's configured in its own
provider-config.yaml (API keys) -- a correctly-installed `uncover` with no
provider configured simply returns nothing, not an error. The common-query
syntax (`hostname:"..."`) is uncover's attempt to translate one query
across engines with different native DSLs; verify it against a real run's
output and `WEBRECON_UNCOVER_QUERY_TEMPLATE` before trusting it blindly.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import threading
import time

from .config import CONFIG
from .models import Host
from .progress import say
from .scope import Scope
from .toolrunner import (
    BudgetExceeded,
    RunBudget,
    binary_available,
    harden_with_os_timeout,
    verify_tool_signature,
)


def _in_scope(scope: Scope, name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return scope.is_domain_in_scope(name)
    return scope.is_ip_in_scope(name)


def _parse_uncover_line(line: str, errors: list[str]) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        errors.append(f"could not parse uncover output line: {line[:120]!r}")
        return None


def _load_fixture() -> list[dict]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "uncover_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def discover_hosts(
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
) -> list[Host]:
    if CONFIG.dry_run:
        return [Host(**h) for h in _load_fixture() if _in_scope(scope, h["name"])]

    if not binary_available(CONFIG.uncover_bin):
        errors.append(f"{CONFIG.uncover_bin!r} not on PATH -- skipped broader external discovery")
        return []
    if not verify_tool_signature(CONFIG.uncover_bin, ["projectdiscovery", "uncover"]):
        errors.append(
            f"the {CONFIG.uncover_bin!r} on PATH doesn't look like ProjectDiscovery's "
            "uncover -- set WEBRECON_UNCOVER_BIN to the full path of the real binary "
            "(commonly ~/go/bin/uncover) -- skipped broader external discovery"
        )
        return []

    apexes = scope.apex_domains()
    if not apexes:
        return []

    hosts: dict[str, Host] = {}
    hard_timeout = CONFIG.uncover_timeout_sec

    for apex in apexes:
        try:
            budget.charge_host(apex)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break

        query = CONFIG.uncover_query_template.format(domain=apex)
        say(f"querying uncover for {apex!r} ({query!r}, hard-killed at {hard_timeout}s)...")

        cmd = [
            CONFIG.uncover_bin,
            "-silent",
            "-json",
            "-query", query,
            "-limit", str(CONFIG.uncover_limit),
            "-timeout", str(CONFIG.uncover_http_timeout_sec),
        ]
        if CONFIG.uncover_engines:
            cmd += ["-engine", CONFIG.uncover_engines]
        cmd = harden_with_os_timeout(cmd, hard_timeout)

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            errors.append(f"could not start uncover for {apex!r}: {exc}")
            continue

        stderr_chunks: list[str] = []

        def _drain_stderr(proc=proc) -> None:
            try:
                for chunk in proc.stderr:
                    stderr_chunks.append(chunk)
            except Exception:
                pass

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_thread.start()

        start = time.time()
        found_this_apex = 0
        python_side_deadline = hard_timeout + 30
        stop_reason = None

        for line in proc.stdout:
            data = _parse_uncover_line(line, errors)
            if not data:
                continue
            ip = data.get("ip") or ""
            name = data.get("host") or data.get("hostname") or ip
            port = data.get("port")
            if not name or not _in_scope(scope, name):
                continue

            existing = hosts.get(name)
            if existing is None:
                existing = Host(name=name, ips=[ip] if ip else [], source="uncover")
                hosts[name] = existing
            elif ip and ip not in existing.ips:
                existing.ips.append(ip)
            if port is not None:
                try:
                    port_int = int(port)
                except (TypeError, ValueError):
                    port_int = None
                if port_int is not None and port_int not in existing.ports:
                    existing.ports.append(port_int)
            found_this_apex += 1

            if time.time() - start > python_side_deadline:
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

        if stop_reason == "python_deadline":
            errors.append(
                f"uncover exceeded {python_side_deadline}s in our own read loop for {apex!r} "
                "and was stopped -- the 'timeout' coreutil wrapper should have caught this "
                "sooner; check it's on PATH"
            )
        elif proc.returncode in (124, 137):
            errors.append(f"uncover hit the {hard_timeout}s hard time limit for {apex!r} and was killed")
        elif proc.returncode not in (0, None):
            errors.append(f"uncover exited {proc.returncode} for {apex!r}: {stderr_tail}")

        say(f"uncover for {apex!r}: {found_this_apex} in-scope hit(s)")

        try:
            budget.check_time()
        except BudgetExceeded as exc:
            errors.append(f"{exc} (broader external discovery stopped early; partial results kept)")
            break

    result = list(hosts.values())
    say(f"broader external discovery complete: {len(result)} host(s) found")
    return result
