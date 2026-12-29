from webrecon.scope import Scope, ScopeError
import pytest


def test_wildcard_matches_subdomain_and_apex():
    scope = Scope(domains=["*.example.com"])
    assert scope.is_domain_in_scope("example.com")
    assert scope.is_domain_in_scope("api.example.com")
    assert scope.is_domain_in_scope("deep.sub.example.com")
    assert not scope.is_domain_in_scope("example.org")
    assert not scope.is_domain_in_scope("notexample.com")


def test_exact_domain_does_not_match_subdomains():
    scope = Scope(domains=["example.com"])
    assert scope.is_domain_in_scope("example.com")
    assert not scope.is_domain_in_scope("api.example.com")


def test_exclusion_overrides_inclusion():
    scope = Scope(domains=["*.example.com"], exclude_domains=["internal.example.com"])
    assert scope.is_domain_in_scope("api.example.com")
    assert not scope.is_domain_in_scope("internal.example.com")


def test_ip_ranges_and_exclusions():
    scope = Scope(
        domains=["example.com"],
        ip_ranges=["203.0.113.0/24"],
        exclude_ip_ranges=["203.0.113.128/25"],
    )
    assert scope.is_ip_in_scope("203.0.113.10")
    assert not scope.is_ip_in_scope("203.0.113.200")
    assert not scope.is_ip_in_scope("8.8.8.8")


def test_url_in_scope_checks_hostname():
    scope = Scope(domains=["*.example.com"])
    assert scope.is_url_in_scope("https://api.example.com/path?x=1")
    assert not scope.is_url_in_scope("https://evil.net/redirect")


def test_empty_scope_rejected():
    with pytest.raises(ScopeError):
        Scope()


def test_apex_domains_strips_wildcard_marker():
    scope = Scope(domains=["*.example.com", "other.net"])
    assert scope.apex_domains() == ["example.com", "other.net"]
