"""Stage 3b: CVE correlation.

Looks up each distinct fingerprinted product name (from Service.tech,
already populated by httpx's -tech-detect in fingerprint.py) against a
public vulnerability database via ProjectDiscovery's `vulnx` CLI, which
replaced the now-deprecated `cvemap`. Calls are anonymous HTTP requests to
vulnx's own backend (SecurityContext) -- no API key, no provider config
file, unlike uncover.py. Like historical.py/uncover.py, this never touches
the target itself, only a third-party API, so it doesn't consult
BlockTracker and isn't Scope-checked (it isn't host-keyed at all -- the
query is a bare product name, not a hostname or IP).

Important limitation: matching is by product name only, not a resolved
CPE/version range. vulnx *can* filter by exact version (`--cpe` or
`--product vendor:product --version x.y.z`), but that requires knowing the
right CPE vendor/product slug for each tech name httpx reports, which
isn't reliably derivable from a bare string like "nginx" or "PHP" without
a vendor/product mapping table this build doesn't have. So every CVE
found for a product name is attached to every TechItem with that name,
regardless of the specific version detected -- these are "this product has
known CVEs" leads for a human (or investigate.py) to check against the
actual version, not confirmed vulnerable-version findings. Treat `cves` on
a TechItem the same way the rest of this pipeline treats a Lead: evidence
to look into, not a verdict.
"""

from __future__ import annotations

import json
import subprocess

from .config import CONFIG
from .models import CveMatch, Service
from .progress import say
from .toolrunner import BudgetExceeded, RunBudget, binary_available, harden_with_os_timeout, verify_tool_signature


def _parse_cve_item(obj: dict) -> CveMatch | None:
    cve_id = obj.get("cve_id") or obj.get("id")
    if not cve_id:
        return None

    severity = obj.get("severity")

    cvss_score = obj.get("cvss_score")
    if cvss_score is None:
        cvss = obj.get("cvss")
        if isinstance(cvss, dict):
            cvss_score = cvss.get("score")
    try:
        cvss_score = float(cvss_score) if cvss_score is not None else None
    except (TypeError, ValueError):
        cvss_score = None

    summary = obj.get("summary") or obj.get("description") or obj.get("short_description")

    return CveMatch(
        id=str(cve_id),
        severity=str(severity) if severity else None,
        cvss_score=cvss_score,
        is_kev=bool(obj.get("is_kev") or obj.get("kev")),
        has_poc=bool(obj.get("is_poc") or obj.get("poc")),
        summary=summary,
    )


def _load_fixture() -> dict:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "vulnx_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _distinct_products(services: list[Service]) -> list[str]:
    names = {t.name for s in services for t in s.tech if t.name}
    return sorted(names)


def _query_vulnx(product: str, errors: list[str]) -> list[CveMatch]:
    hard_timeout = CONFIG.cve_timeout_sec
    say(f"querying vulnx for product {product!r} (hard-killed at {hard_timeout}s)...")

    cmd = harden_with_os_timeout(
        [
            CONFIG.vulnx_bin,
            "--timeout", f"{CONFIG.cve_http_timeout_sec}s",
            "search",
            "--product", product,
            "--json",
            "--silent",
            "--limit", str(CONFIG.cve_limit_per_product),
        ],
        hard_timeout,
    )

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=hard_timeout + 30)
    except subprocess.TimeoutExpired:
        errors.append(
            f"vulnx exceeded {hard_timeout + 30}s in our own wait for product {product!r} "
            "and was stopped -- the 'timeout' coreutil wrapper should have caught this "
            "sooner; check it's on PATH"
        )
        return []
    except OSError as exc:
        errors.append(f"could not start vulnx for product {product!r}: {exc}")
        return []

    if proc.returncode in (124, 137):
        errors.append(f"vulnx hit the {hard_timeout}s hard time limit for product {product!r} and was killed")
        return []
    if proc.returncode != 0:
        errors.append(f"vulnx exited {proc.returncode} for product {product!r}: {proc.stderr[-300:]}")
        return []

    stdout = proc.stdout.strip()
    if not stdout:
        return []
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        errors.append(f"could not parse vulnx output for product {product!r}: {stdout[:120]!r}")
        return []

    raw_results = payload.get("results") if isinstance(payload, dict) else payload
    if not isinstance(raw_results, list):
        return []

    matches = []
    for obj in raw_results:
        if not isinstance(obj, dict):
            continue
        match = _parse_cve_item(obj)
        if match is not None:
            matches.append(match)

    say(f"vulnx for product {product!r}: {len(matches)} CVE(s) found")
    return matches


def correlate_cves(services: list[Service], budget: RunBudget, errors: list[str]) -> None:
    """Mutates TechItem.cves in place across `services`."""
    products = _distinct_products(services)
    if not products:
        return

    if CONFIG.dry_run:
        fixture = _load_fixture()
        for s in services:
            for t in s.tech:
                matches = fixture.get(t.name.lower())
                if matches:
                    t.cves = [CveMatch(**m) for m in matches]
        return

    if not binary_available(CONFIG.vulnx_bin):
        errors.append(f"{CONFIG.vulnx_bin!r} not on PATH -- skipped CVE correlation")
        return
    if not verify_tool_signature(CONFIG.vulnx_bin, ["vulnx", "projectdiscovery", "securitycontext"], version_flag="--version"):
        errors.append(
            f"the {CONFIG.vulnx_bin!r} on PATH doesn't look like ProjectDiscovery's "
            "vulnx -- set WEBRECON_VULNX_BIN to the full path of the real binary -- "
            "skipped CVE correlation"
        )
        return

    cache: dict[str, list[CveMatch]] = {}
    for product in products:
        try:
            budget.check_time()
        except BudgetExceeded as exc:
            errors.append(f"{exc} (CVE correlation stopped early; partial results kept)")
            break

        key = product.lower()
        if key not in cache:
            cache[key] = _query_vulnx(key, errors)

    for s in services:
        for t in s.tech:
            matches = cache.get(t.name.lower())
            if matches:
                t.cves = list(matches)
