"""Human-readable terminal summary of a ReconResult, printed by cli.py
after a run completes -- in addition to, not instead of, the JSON output
file. Pure formatting: takes already-built models, returns text, does no
I/O of its own, so it's easy to test without a real run.
"""

from __future__ import annotations

from .models import Host, Lead, Priority, ReconResult, Service

_PRIORITY_ORDER = {Priority.critical: 0, Priority.high: 1, Priority.medium: 2, Priority.low: 3}
_MAX_HOSTS_SHOWN = 20
_MAX_LEADS_SHOWN = 20
_MAX_CVE_IDS_PER_TECH = 3


def _format_host_line(host: Host) -> str:
    bits = [host.name]
    if host.ips:
        shown = ", ".join(host.ips[:3])
        bits.append(f"({shown}{', ...' if len(host.ips) > 3 else ''})")
    if host.ports:
        bits.append(f"ports: {', '.join(str(p) for p in sorted(host.ports))}")
    if host.cdn:
        bits.append(f"cdn: {host.cdn}")
    if host.wildcard_dns:
        bits.append("[wildcard DNS]")
    return "  - " + " ".join(bits)


def _notable_cve_lines(services: list[Service]) -> list[str]:
    lines = []
    for s in services:
        for t in s.tech:
            if not t.cves:
                continue
            tags = []
            if any(c.is_kev for c in t.cves):
                tags.append("CISA KEV")
            if any(c.has_poc for c in t.cves):
                tags.append("PoC public")
            tag_str = f" [{', '.join(tags)}]" if tags else ""
            ids = ", ".join(c.id for c in t.cves[:_MAX_CVE_IDS_PER_TECH])
            more = len(t.cves) - _MAX_CVE_IDS_PER_TECH
            suffix = f" (+{more} more)" if more > 0 else ""
            label = f"{t.name}:{t.version}" if t.version else t.name
            lines.append(f"  - {s.host} -- {label}: {ids}{suffix}{tag_str}")
    return lines


def _format_lead_line(lead: Lead) -> str:
    return f"  [{lead.priority.value.upper():<8}] {lead.target} -- {lead.hypothesis}"


def render_summary(result: ReconResult) -> str:
    """Returns a multi-line human-readable rundown of `result`, or ''
    if there's nothing to show (e.g. an empty/all-skipped run)."""
    sections: list[str] = []

    hosts = result.hosts
    if hosts:
        lines = [f"Hosts ({len(hosts)}):"]
        lines.extend(_format_host_line(h) for h in hosts[:_MAX_HOSTS_SHOWN])
        if len(hosts) > _MAX_HOSTS_SHOWN:
            lines.append(f"  ... and {len(hosts) - _MAX_HOSTS_SHOWN} more -- see the JSON output")
        sections.append("\n".join(lines))

    cve_lines = _notable_cve_lines(result.services)
    if cve_lines:
        header = "Known CVEs by product name (not version-confirmed -- see README):"
        sections.append("\n".join([header, *cve_lines]))

    leads = sorted(result.leads, key=lambda lead: _PRIORITY_ORDER[lead.priority])
    if leads:
        lines = [f"Leads ({len(leads)}):"]
        lines.extend(_format_lead_line(lead) for lead in leads[:_MAX_LEADS_SHOWN])
        if len(leads) > _MAX_LEADS_SHOWN:
            lines.append(f"  ... and {len(leads) - _MAX_LEADS_SHOWN} more -- see the JSON output")
        sections.append("\n".join(lines))

    return "\n\n".join(sections)
