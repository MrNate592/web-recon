"""Stage 2: asset discovery.

Subdomain enumeration (subfinder, with a crt.sh certificate-transparency
fallback that needs no extra binary) -> DNS resolution -> wildcard-DNS
calibration -> a rough CDN/hosting guess. Produces the `hosts` list of the
output contract.
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import time
import urllib.request

from .config import CONFIG
from .models import Host
from .progress import Heartbeat, say
from .toolrunner import BudgetExceeded, RunBudget

try:
    import dns.resolver
except ImportError:  # pragma: no cover - surfaced clearly at call time instead
    dns = None

_CDN_HINTS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "cloudfront": "CloudFront",
    "azureedge": "Azure CDN",
    "googleusercontent": "Google",
    "incapdns": "Imperva Incapsula",
    "sucuri": "Sucuri",
}


def _load_fixture(name: str) -> list[str]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / name
    return json.loads(path.read_text(encoding="utf-8"))


def enumerate_subdomains(apex: str, errors: list[str]) -> list[str]:
    """Passive enumeration only -- no requests hit the target itself here."""
    if CONFIG.dry_run:
        return [n for n in _load_fixture("subfinder_sample.json") if n.endswith(apex)]

    say(f"[{apex}] enumerating subdomains (subfinder + crt.sh)...")
    names: set[str] = {apex}

    if shutil.which(CONFIG.subfinder_bin):
        try:
            with Heartbeat(f"[{apex}] subfinder"):
                proc = subprocess.run(
                    [CONFIG.subfinder_bin, "-silent", "-d", apex, "-json"],
                    capture_output=True,
                    text=True,
                    timeout=CONFIG.tool_timeout_sec,
                )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    names.add(json.loads(line)["host"])
                except (json.JSONDecodeError, KeyError):
                    continue
        except subprocess.TimeoutExpired:
            errors.append(f"subfinder timed out for {apex}")
    else:
        errors.append(f"{CONFIG.subfinder_bin!r} not on PATH -- skipped active enumeration")

    try:
        with Heartbeat(f"[{apex}] crt.sh lookup"):
            names |= _query_crtsh(apex)
    except (OSError, json.JSONDecodeError) as exc:
        # OSError covers urllib.error.URLError *and* raw socket/TLS read
        # timeouts (TimeoutError), which urlopen doesn't always wrap -- a
        # slow/overloaded crt.sh should be a logged miss, not a crash.
        errors.append(f"crt.sh lookup failed for {apex}: {exc!r}")

    say(f"[{apex}] {len(names)} candidate name(s) found")
    return sorted(names)


def _query_crtsh(apex: str) -> set[str]:
    url = f"https://crt.sh/?q={urllib.request.quote('%.' + apex)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "webrecon/0.1"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    names: set[str] = set()
    for entry in data:
        for n in entry.get("name_value", "").split("\n"):
            n = n.strip().lstrip("*.").lower()
            if n:
                names.add(n)
    return names


def _resolve(name: str, rtype: str) -> list[str]:
    if dns is None:
        raise RuntimeError("dnspython is required -- pip install -r requirements.txt")
    resolver = dns.resolver.Resolver()
    resolver.timeout = CONFIG.dns_timeout_sec
    resolver.lifetime = CONFIG.dns_timeout_sec
    try:
        return [str(r).rstrip(".") for r in resolver.resolve(name, rtype)]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []


def _wildcard_signature(apex: str) -> set[str]:
    probe = f"wildcard-check-{secrets.token_hex(8)}.{apex}"
    return set(_resolve(probe, "A"))


def resolve_hosts(
    names: list[str], apex: str, errors: list[str], budget: RunBudget
) -> list[Host]:
    if CONFIG.dry_run:
        fixture = _load_fixture("resolved_hosts_sample.json")
        return [Host(**h) for h in fixture if h["name"] in names or h["name"] == apex]

    say(f"[{apex}] resolving {len(names)} candidate name(s) via DNS...")
    wildcard_ips = _wildcard_signature(apex)
    hosts: list[Host] = []
    last_report = time.time()
    for i, name in enumerate(names, start=1):
        if time.time() - last_report >= 10:
            say(f"[{apex}] DNS: {i}/{len(names)} checked, {len(hosts)} live so far...")
            last_report = time.time()
        try:
            budget.charge_host(name)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        ips = _resolve(name, "A")
        is_wildcard = bool(wildcard_ips) and bool(ips) and set(ips).issubset(wildcard_ips)

        cname_targets = _resolve(name, "CNAME")
        cdn = None
        for target in cname_targets:
            for hint, label in _CDN_HINTS.items():
                if hint in target.lower():
                    cdn = label
                    break
            if cdn:
                break

        if not ips and not cname_targets:
            continue  # dead name, nothing to carry forward

        hosts.append(
            Host(
                name=name,
                ips=ips,
                cdn=cdn,
                ports=[],
                wildcard_dns=is_wildcard,
                source="subfinder+crtsh" if name != apex else "scope",
            )
        )
    say(f"[{apex}] DNS resolution complete: {len(hosts)} live host(s)")
    return hosts
