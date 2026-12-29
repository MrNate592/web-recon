"""Scope intake and validation.

Everything the agent is allowed to touch gets normalized into a Scope object
*once*, up front. Every tool call later in the pipeline is checked against it
here in code -- not left to the LLM's judgment -- because scope drift
(redirects, CDN IPs, shared hosting, third-party assets) is one of the easiest
ways a recon run wanders somewhere it shouldn't.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


class ScopeError(ValueError):
    pass


def _domain_matches(name: str, pattern: str) -> bool:
    """`pattern` is either an exact domain ("example.com") or a wildcard
    ("*.example.com"), which also matches the bare apex per common convention."""
    name = name.rstrip(".").lower()
    pattern = pattern.rstrip(".").lower()
    if pattern.startswith("*."):
        apex = pattern[2:]
        return name == apex or name.endswith("." + apex)
    return name == pattern


@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)
    ip_ranges: list[str] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_ip_ranges: list[str] = field(default_factory=list)

    _networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, repr=False
    )
    _exclude_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, repr=False
    )

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(r, strict=False) for r in self.ip_ranges]
        self._exclude_networks = [
            ipaddress.ip_network(r, strict=False) for r in self.exclude_ip_ranges
        ]
        if not self.domains and not self.ip_ranges:
            raise ScopeError("scope must declare at least one domain or IP range")

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            domains=data.get("domains", []),
            ip_ranges=data.get("ip_ranges", []),
            exclude_domains=data.get("exclude_domains", []) or data.get("exclude", []),
            exclude_ip_ranges=data.get("exclude_ip_ranges", []),
        )

    def is_domain_in_scope(self, name: str) -> bool:
        if any(_domain_matches(name, p) for p in self.exclude_domains):
            return False
        return any(_domain_matches(name, p) for p in self.domains)

    def is_ip_in_scope(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr in net for net in self._exclude_networks):
            return False
        return any(addr in net for net in self._networks)

    def is_url_in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname
        if not host:
            return False
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return self.is_domain_in_scope(host)
        return self.is_ip_in_scope(host)

    def apex_domains(self) -> list[str]:
        """Bare domains suitable for seeding subdomain enumeration (strips the
        wildcard marker off entries like "*.example.com"), deduplicated since
        a scope commonly lists both "example.com" and "*.example.com"."""
        seen: dict[str, None] = {}
        for d in self.domains:
            apex = d[2:] if d.startswith("*.") else d
            seen.setdefault(apex, None)
        return list(seen)
