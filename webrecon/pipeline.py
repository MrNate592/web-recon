"""Ties the stages together: scope -> discovery -> fingerprint -> leads ->
ReconResult. This is the one place that owns ordering and scope filtering
between stages; individual stage modules stay pure/deterministic."""

from __future__ import annotations

import time

from . import bruteforce, crawl, cve, discovery, fingerprint, historical, leads, portscan, uncover, wellknown
from .backoff import BlockTracker
from .config import CONFIG
from .models import Endpoint, ReconMeta, ReconResult
from .progress import say
from .scope import Scope
from .toolrunner import BudgetExceeded, RunBudget


def run(scope: Scope, *, skip_leads: bool = False) -> ReconResult:
    started_at = time.time()
    errors: list[str] = []
    budget = RunBudget(
        max_hosts=CONFIG.max_hosts,
        max_wall_clock_sec=CONFIG.max_wall_clock_sec,
    )
    tracker = BlockTracker(give_up_after=CONFIG.block_giveup_after)
    say(
        f"starting run: {len(scope.domains)} domain(s), {len(scope.ip_ranges)} IP range(s) "
        f"-- budget {CONFIG.max_hosts} hosts / {CONFIG.max_wall_clock_sec}s"
    )

    all_hosts = []
    for apex in scope.apex_domains():
        candidates = discovery.enumerate_subdomains(apex, errors)
        # Enforce scope before DNS even runs -- a passive source can return
        # names outside an exclusion carve-out of a wildcard domain.
        in_scope_candidates = [c for c in candidates if scope.is_domain_in_scope(c)]
        all_hosts.extend(discovery.resolve_hosts(in_scope_candidates, apex, errors, budget))
        try:
            budget.check_time()
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break

    # Broader external discovery (uncover) never touches the target -- it
    # only queries third-party search-engine APIs -- so it runs independent
    # of scope resolution above and can surface hosts/IPs subfinder+DNS+
    # crt.sh never would. Merge by name: a brand-new host is added outright,
    # while a host discovery.py already found gets uncover's extra ips/ports
    # folded in rather than a duplicate entry.
    try:
        uncover_hosts = uncover.discover_hosts(scope, budget, errors)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        uncover_hosts = []

    hosts_by_name = {h.name: h for h in all_hosts}
    for uh in uncover_hosts:
        existing = hosts_by_name.get(uh.name)
        if existing is None:
            all_hosts.append(uh)
            hosts_by_name[uh.name] = uh
            continue
        for ip in uh.ips:
            if ip not in existing.ips:
                existing.ips.append(ip)
        for port in uh.ports:
            if port not in existing.ports:
                existing.ports.append(port)

    fingerprint_targets = [h.name for h in all_hosts if not h.wildcard_dns]

    try:
        ports_by_host = portscan.scan_ports(fingerprint_targets, scope, budget, errors, tracker)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        ports_by_host = {}
    for host in all_hosts:
        # Append, don't overwrite -- uncover may have already put ports on
        # this host above, from a source naabu's own top-N scan might miss.
        for port in ports_by_host.get(host.name, []):
            if port not in host.ports:
                host.ports.append(port)

    try:
        services = fingerprint.probe_services(fingerprint_targets, scope, budget, errors, tracker)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        services = []

    # CVE correlation never touches the target either -- it looks up
    # already-fingerprinted product names against a public vulnerability
    # database -- so like uncover/historical it's exempt from Scope checks
    # and WAF backoff. Mutates services' TechItem.cves in place.
    try:
        cve.correlate_cves(services, budget, errors)
    except BudgetExceeded as exc:
        errors.append(str(exc))

    try:
        wellknown_endpoints = wellknown.probe_well_known(services, scope, budget, errors, tracker)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        wellknown_endpoints = []

    try:
        crawled_endpoints = crawl.crawl_endpoints(services, scope, budget, errors, tracker)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        crawled_endpoints = []

    # Passive historical endpoint discovery (gau) never touches the target --
    # it only queries third-party archives -- so it has no ordering
    # dependency on the HTTP stages above; it runs off the same host list as
    # portscan for the same reason, not off `services`.
    try:
        historical_endpoints = historical.discover_historical(fingerprint_targets, scope, budget, errors)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        historical_endpoints = []

    # Brute-forcing runs last: it's the noisiest stage, so it benefits most
    # from whatever blocks wellknown/crawl already surfaced in `tracker`.
    try:
        bruteforced_endpoints = bruteforce.brute_force(services, scope, budget, errors, tracker)
    except BudgetExceeded as exc:
        errors.append(str(exc))
        bruteforced_endpoints = []

    # Dedupe by URL -- katana's own -kf flag already fetches robots.txt/
    # sitemap.xml, so there's deliberate overlap with the wellknown stage.
    # wellknown's entries come first so its auth_required inference and
    # source="spec" tagging win over crawl's plainer classification; a live
    # crawl hit beats an archived URL (which may be stale), which in turn
    # beats a brute-forced guess, since a real discovered link always wins
    # over a wordlist hit at the same URL.
    seen_urls: set[str] = set()
    endpoints: list[Endpoint] = []
    for ep in wellknown_endpoints + crawled_endpoints + historical_endpoints + bruteforced_endpoints:
        if ep.url not in seen_urls:
            seen_urls.add(ep.url)
            endpoints.append(ep)

    result_leads = []
    if not skip_leads:
        result_leads = leads.generate(all_hosts, services, endpoints, errors)

    say(
        f"run complete: {len(all_hosts)} host(s), {len(services)} service(s), "
        f"{len(endpoints)} endpoint(s), {len(result_leads)} lead(s), {len(errors)} error(s)"
    )

    return ReconResult(
        scope_domains=scope.domains,
        hosts=all_hosts,
        services=services,
        endpoints=endpoints,
        leads=result_leads,
        meta=ReconMeta(
            started_at=started_at,
            finished_at=time.time(),
            dry_run=CONFIG.dry_run,
            errors=errors,
            blocked_events=tracker.events,
        ),
    )
