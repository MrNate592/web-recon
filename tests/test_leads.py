from webrecon.leads import _describe_tech, _summarize
from webrecon.models import CveMatch, Service, TechItem


def test_describe_tech_plain_when_no_cves():
    assert _describe_tech(TechItem(name="Express")) == "Express"
    assert _describe_tech(TechItem(name="nginx", version="1.18.0")) == "nginx:1.18.0"


def test_describe_tech_includes_cve_ids_and_tags():
    t = TechItem(
        name="Apache",
        version="2.4.41",
        cves=[CveMatch(id="CVE-2021-41773", severity="critical", is_kev=True, has_poc=True)],
    )
    desc = _describe_tech(t)
    assert desc.startswith("Apache:2.4.41 [CVEs found for this product name, not version-confirmed:")
    assert "CVE-2021-41773" in desc
    assert "CISA KEV" in desc
    assert "PoC public" in desc
    assert "critical" in desc


def test_describe_tech_caps_listed_cves_and_counts_the_rest():
    t = TechItem(
        name="nginx",
        cves=[CveMatch(id=f"CVE-2020-{i:04d}") for i in range(7)],
    )
    desc = _describe_tech(t)
    assert "+2 more" in desc
    assert desc.count("CVE-2020-") == 5  # only the first 5 ids are listed individually


def test_summarize_tech_field_uses_describe_tech():
    services = [
        Service(
            host="www.example.com",
            url="https://www.example.com",
            status=200,
            tech=[TechItem(name="nginx", version="1.18.0", cves=[CveMatch(id="CVE-2021-23017")])],
            source="httpx",
        )
    ]
    summary = _summarize([], services, [])
    assert summary["services"][0]["tech"] == [
        "nginx:1.18.0 [CVEs found for this product name, not version-confirmed: CVE-2021-23017]"
    ]
