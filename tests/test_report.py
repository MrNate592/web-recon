from webrecon.models import CveMatch, Host, Lead, ReconResult, Service, TechItem
from webrecon.report import render_summary


def test_render_summary_empty_result_returns_empty_string():
    assert render_summary(ReconResult()) == ""


def test_render_summary_lists_hosts_with_ips_ports_cdn_and_wildcard():
    result = ReconResult(
        hosts=[
            Host(name="www.example.com", ips=["1.2.3.4"], ports=[80, 443], cdn="cloudflare", source="subfinder"),
            Host(name="*.example.com", wildcard_dns=True, source="subfinder"),
        ]
    )
    summary = render_summary(result)
    assert "Hosts (2):" in summary
    assert "www.example.com (1.2.3.4) ports: 80, 443 cdn: cloudflare" in summary
    assert "[wildcard DNS]" in summary


def test_render_summary_truncates_many_ips():
    result = ReconResult(hosts=[Host(name="h", ips=["1", "2", "3", "4", "5"], source="x")])
    summary = render_summary(result)
    assert "(1, 2, 3, ...)" in summary


def test_render_summary_caps_hosts_shown_and_notes_the_rest():
    hosts = [Host(name=f"h{i}.example.com", source="x") for i in range(25)]
    summary = render_summary(ReconResult(hosts=hosts))
    assert "... and 5 more" in summary


def test_render_summary_flags_kev_and_poc_cves():
    result = ReconResult(
        services=[
            Service(
                host="www.example.com",
                url="https://www.example.com",
                status=200,
                tech=[TechItem(name="Apache", version="2.4.41", cves=[CveMatch(id="CVE-2021-41773", is_kev=True, has_poc=True)])],
                source="httpx",
            )
        ]
    )
    summary = render_summary(result)
    assert "Known CVEs by product name" in summary
    assert "www.example.com -- Apache:2.4.41: CVE-2021-41773" in summary
    assert "CISA KEV" in summary
    assert "PoC public" in summary


def test_render_summary_omits_tech_with_no_cves():
    result = ReconResult(
        services=[
            Service(host="h", url="https://h", status=200, tech=[TechItem(name="Express")], source="httpx")
        ]
    )
    summary = render_summary(result)
    assert "Known CVEs" not in summary


def test_render_summary_caps_cve_ids_shown_per_tech():
    cves = [CveMatch(id=f"CVE-2020-{i:04d}") for i in range(6)]
    result = ReconResult(
        services=[Service(host="h", url="https://h", status=200, tech=[TechItem(name="nginx", cves=cves)], source="httpx")]
    )
    summary = render_summary(result)
    assert "(+3 more)" in summary
    assert summary.count("CVE-2020-") == 3


def test_render_summary_sorts_leads_by_priority_and_caps_count():
    leads = [
        Lead(id="a", target="t1", hypothesis="low prio", priority="low"),
        Lead(id="b", target="t2", hypothesis="critical prio", priority="critical"),
        Lead(id="c", target="t3", hypothesis="high prio", priority="high"),
    ]
    summary = render_summary(ReconResult(leads=leads))
    assert "Leads (3):" in summary
    first_line_idx = summary.index("[CRITICAL")
    second_line_idx = summary.index("[HIGH")
    third_line_idx = summary.index("[LOW")
    assert first_line_idx < second_line_idx < third_line_idx


def test_render_summary_caps_leads_shown_and_notes_the_rest():
    leads = [Lead(id=str(i), target="t", hypothesis="h", priority="low") for i in range(25)]
    summary = render_summary(ReconResult(leads=leads))
    assert "... and 5 more" in summary
