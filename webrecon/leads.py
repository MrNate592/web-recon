"""Stage 5: lead generation. Summarizes the structured recon data (never raw
tool output -- that would flood the model's context) and asks the LLM for
ranked, evidenced leads."""

from __future__ import annotations

from .config import CONFIG
from .llm_client import generate_leads
from .models import Endpoint, Host, Lead, Service, TechItem
from .progress import say


def _describe_tech(t: TechItem) -> str:
    label = f"{t.name}:{t.version}" if t.version else t.name
    if not t.cves:
        return label

    bits = []
    for c in t.cves[:5]:  # cap per-tech noise in the prompt
        tags = [tag for tag in (("CISA KEV" if c.is_kev else None), ("PoC public" if c.has_poc else None), c.severity) if tag]
        bits.append(f"{c.id} ({', '.join(tags)})" if tags else c.id)
    more = len(t.cves) - len(bits)
    if more > 0:
        bits.append(f"+{more} more")

    # Matched by product name only, not a confirmed vulnerable-version hit
    # (see webrecon/cve.py) -- spell that out so the LLM doesn't treat a
    # listed CVE as proof this exact version is affected.
    return f"{label} [CVEs found for this product name, not version-confirmed: {'; '.join(bits)}]"


def _summarize(hosts: list[Host], services: list[Service], endpoints: list[Endpoint]) -> dict:
    sample = endpoints[: CONFIG.max_endpoints_in_summary]
    return {
        "hosts": [
            {"name": h.name, "ips": h.ips, "cdn": h.cdn, "wildcard_dns": h.wildcard_dns}
            for h in hosts
        ],
        "services": [
            {
                "host": s.host,
                "url": s.url,
                "status": s.status,
                "title": s.title,
                "tech": [_describe_tech(t) for t in s.tech],
            }
            for s in services
        ],
        "endpoints_total_count": len(endpoints),
        "endpoints_sample": [
            {"url": e.url, "method": e.method, "params": e.params, "source": e.source}
            for e in sample
        ],
    }


def generate(
    hosts: list[Host], services: list[Service], endpoints: list[Endpoint], errors: list[str]
) -> list[Lead]:
    if not hosts and not services:
        return []
    say(f"generating leads ({CONFIG.llm_backend} backend)...")
    try:
        raw_leads = generate_leads(_summarize(hosts, services, endpoints), CONFIG.max_leads)
    except Exception as exc:  # LLM/network failure shouldn't kill the whole run
        errors.append(f"lead generation failed: {exc}")
        return []

    leads = []
    for item in raw_leads:
        try:
            leads.append(Lead(**item))
        except Exception as exc:
            errors.append(f"dropped malformed lead {item!r}: {exc}")
    say(f"lead generation complete: {len(leads)} lead(s)")
    return leads
