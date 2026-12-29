"""All tunables in one place, read from environment variables so the same
code runs unchanged on your Windows dev box (--dry-run) and the Linux VM
(real tool binaries on PATH)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_WORDLIST = str(Path(__file__).resolve().parent.parent / "wordlists" / "common.txt")


def _int(name: str, default: int) -> int:
    val = os.environ.get(name)
    return int(val) if val else default


def _bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    dry_run: bool = _bool("WEBRECON_DRY_RUN", False)

    subfinder_bin: str = os.environ.get("WEBRECON_SUBFINDER_BIN", "subfinder")
    httpx_bin: str = os.environ.get("WEBRECON_HTTPX_BIN", "httpx")
    naabu_bin: str = os.environ.get("WEBRECON_NAABU_BIN", "naabu")
    katana_bin: str = os.environ.get("WEBRECON_KATANA_BIN", "katana")
    gau_bin: str = os.environ.get("WEBRECON_GAU_BIN", "gau")
    uncover_bin: str = os.environ.get("WEBRECON_UNCOVER_BIN", "uncover")

    dns_timeout_sec: float = float(os.environ.get("WEBRECON_DNS_TIMEOUT", "5"))
    tool_timeout_sec: int = _int("WEBRECON_TOOL_TIMEOUT", 120)

    # Port scanning (naabu). Connect scan (not SYN) so it works without
    # root/CAP_NET_RAW out of the box, and only the top N ports by default
    # rather than a full 1-65535 sweep -- the one stage that looks beyond
    # HTTP(S), so it gets its own conservative rate default.
    portscan_top_ports: int = _int("WEBRECON_PORTSCAN_TOP_PORTS", 100)
    portscan_timeout_sec: int = _int("WEBRECON_PORTSCAN_TIMEOUT", 120)
    portscan_rate_limit: int = _int("WEBRECON_PORTSCAN_RATE_LIMIT", 150)
    portscan_concurrency: int = _int("WEBRECON_PORTSCAN_CONCURRENCY", 25)

    # Runaway-loop caps (see spec pitfalls: cap hosts, requests, wall-clock).
    max_hosts: int = _int("WEBRECON_MAX_HOSTS", 200)
    max_wall_clock_sec: int = _int("WEBRECON_MAX_WALL_CLOCK", 1800)
    fingerprint_concurrency: int = _int("WEBRECON_FINGERPRINT_CONCURRENCY", 10)

    # Crawl stage (katana). Depth defaults low and parallelism is capped
    # because a handful of real, large sites at depth 2+ can enqueue an
    # enormous crawl frontier before any rate/duration limit catches up --
    # breadth, not just time, needs bounding. Raise once you've seen how
    # big a given target's surface actually is.
    crawl_depth: int = _int("WEBRECON_CRAWL_DEPTH", 1)
    crawl_timeout_sec: int = _int("WEBRECON_CRAWL_TIMEOUT", 180)
    crawl_concurrency: int = _int("WEBRECON_CRAWL_CONCURRENCY", 10)
    crawl_parallelism: int = _int("WEBRECON_CRAWL_PARALLELISM", 5)  # katana -parallelism
    crawl_rate_limit: int = _int("WEBRECON_CRAWL_RATE_LIMIT", 50)  # requests/sec, katana -rate-limit
    max_endpoints_total: int = _int("WEBRECON_MAX_ENDPOINTS", 2000)

    # Well-known/API-spec checks (robots.txt, sitemap.xml, swagger/openapi,
    # GraphQL). Plain stdlib HTTP, no external tool.
    wellknown_timeout_sec: float = float(os.environ.get("WEBRECON_WELLKNOWN_TIMEOUT", "8"))
    wellknown_concurrency: int = _int("WEBRECON_WELLKNOWN_CONCURRENCY", 10)

    # Passive historical endpoint discovery (gau). Queries third-party
    # archives (Wayback Machine, Common Crawl, OTX, urlscan) about each host
    # instead of the host itself, so it's exempt from the WAF/rate-limit
    # backoff below -- there's no live response from the target to read a
    # block signal from. Threads stays low by default out of courtesy to
    # the archive providers, not the target.
    historical_timeout_sec: int = _int("WEBRECON_HISTORICAL_TIMEOUT", 120)
    historical_concurrency: int = _int("WEBRECON_HISTORICAL_CONCURRENCY", 5)
    historical_max_urls_per_host: int = _int("WEBRECON_HISTORICAL_MAX_URLS_PER_HOST", 300)

    # Broader external discovery (uncover). Queries third-party
    # search-engine APIs (Shodan/Censys/FOFA/ZoomEye/Netlas/etc -- whichever
    # uncover's own provider-config.yaml has keys for, several with usable
    # free tiers) about each apex domain instead of the target itself, so
    # like historical.py it's exempt from the WAF/rate-limit backoff below.
    # The query template is a config knob on purpose: which syntax actually
    # returns useful results depends on which engines are configured --
    # that's only knowable by testing against the real provider-config.yaml.
    uncover_query_template: str = os.environ.get("WEBRECON_UNCOVER_QUERY_TEMPLATE", 'hostname:"{domain}"')
    uncover_engines: str = os.environ.get("WEBRECON_UNCOVER_ENGINES", "")  # "" = uncover's own default set
    uncover_limit: int = _int("WEBRECON_UNCOVER_LIMIT", 50)  # per apex domain -- free tiers are typically strict
    uncover_timeout_sec: int = _int("WEBRECON_UNCOVER_TIMEOUT", 120)
    uncover_http_timeout_sec: int = _int("WEBRECON_UNCOVER_HTTP_TIMEOUT", 15)

    # CVE correlation (vulnx -- ProjectDiscovery's current tool for this;
    # it replaced the now-deprecated cvemap). Looks up each distinct
    # fingerprinted product name against a public vulnerability database
    # (SecurityContext) by product name only -- no API key needed, works
    # anonymously. Matching is by product name, not resolved version/CPE
    # (see webrecon/cve.py docstring for why), so results are "known CVEs
    # exist for this product" leads, not confirmed vulnerable-version
    # findings. Not host-keyed at all, so no Scope check and no WAF backoff
    # apply -- only the shared wall-clock budget does.
    vulnx_bin: str = os.environ.get("WEBRECON_VULNX_BIN", "vulnx")
    cve_limit_per_product: int = _int("WEBRECON_CVE_LIMIT_PER_PRODUCT", 25)
    cve_timeout_sec: int = _int("WEBRECON_CVE_TIMEOUT", 60)
    cve_http_timeout_sec: int = _int("WEBRECON_CVE_HTTP_TIMEOUT", 30)

    # WAF/rate-limit backoff, shared across fingerprint/wellknown/crawl.
    # Default: the first detected block (429, or a 403 with a WAF
    # fingerprint) is enough to stop probing that host for the rest of
    # the run -- retrying against an active block is exactly the noisy
    # behavior a recon agent should avoid.
    block_giveup_after: int = _int("WEBRECON_BLOCK_GIVEUP_AFTER", 1)

    # Directory/file brute-forcing (ffuf). Noisiest stage by design -- one
    # ffuf invocation per service (ffuf only fuzzes one -u target at a
    # time), each hard-capped and feeding every match through the same
    # BlockTracker as the other stages.
    ffuf_bin: str = os.environ.get("WEBRECON_FFUF_BIN", "ffuf")
    bruteforce_wordlist: str = os.environ.get("WEBRECON_BRUTEFORCE_WORDLIST", _DEFAULT_WORDLIST)
    bruteforce_timeout_sec: int = _int("WEBRECON_BRUTEFORCE_TIMEOUT", 90)  # hard cap, per host
    bruteforce_threads: int = _int("WEBRECON_BRUTEFORCE_THREADS", 20)  # ffuf's -t
    bruteforce_rate_limit: int = _int("WEBRECON_BRUTEFORCE_RATE_LIMIT", 50)  # ffuf's -rate, req/s

    # Lead-gen LLM call.
    llm_backend: str = os.environ.get("WEBRECON_LLM_BACKEND", "api")  # "api" | "claude_code"
    anthropic_model: str = os.environ.get("WEBRECON_MODEL", "claude-sonnet-5-5")
    max_leads: int = _int("WEBRECON_MAX_LEADS", 20)
    max_endpoints_in_summary: int = _int("WEBRECON_MAX_ENDPOINTS_IN_SUMMARY", 100)

    # claude_code backend only -- shells out to the Claude Code CLI instead of
    # the Anthropic API, billing against a Claude Code subscription.
    claude_cli_bin: str = os.environ.get("WEBRECON_CLAUDE_BIN", "claude")
    claude_cli_model: str = os.environ.get("WEBRECON_CLI_MODEL", "sonnet")
    claude_cli_timeout_sec: int = _int("WEBRECON_CLI_TIMEOUT", 300)
    claude_cli_max_budget_usd: str = os.environ.get("WEBRECON_CLI_MAX_BUDGET_USD", "")

    # Active investigation tool (investigate.py) -- a separate, higher-risk
    # tool from the recon pipeline above: it spawns a real multi-turn
    # agentic loop per lead that actively sends requests to the live
    # target. Deliberately its own model/caps, not shared with lead-gen's
    # anthropic_model/max_leads, since this is a materially different,
    # higher-stakes call. No config/env var exists for the CLI's
    # --confirm-active-testing gate -- that's intentionally CLI-only.
    investigate_model: str = os.environ.get("WEBRECON_INVESTIGATE_MODEL", "claude-sonnet-5-5")
    investigate_max_requests_per_lead: int = _int("WEBRECON_INVESTIGATE_MAX_REQUESTS_PER_LEAD", 15)
    investigate_max_turns_per_lead: int = _int("WEBRECON_INVESTIGATE_MAX_TURNS_PER_LEAD", 25)
    investigate_timeout_per_lead_sec: int = _int("WEBRECON_INVESTIGATE_TIMEOUT_PER_LEAD", 600)
    investigate_http_timeout_sec: float = float(os.environ.get("WEBRECON_INVESTIGATE_HTTP_TIMEOUT", "15"))
    investigate_max_response_body_chars: int = _int("WEBRECON_INVESTIGATE_MAX_BODY_CHARS", 4000)


CONFIG = Config()
