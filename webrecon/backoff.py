"""Shared WAF/rate-limit detection and backoff.

Spec pitfall: WAF/rate limiting. A recon agent that gets blocked and keeps
hitting the same host just as hard afterwards is doing the opposite of
mapping the surface quietly -- it burns the run's time/host budget on a
host that's already stopped giving real signal, and repeated hammering is
exactly the behavior that turns a passive scan into something that looks
like an attack.

`detect_block` is deliberately conservative: a bare 403 with no WAF
fingerprint is left alone, since that's an ordinary access-controlled
endpoint (already captured via `Endpoint.auth_required`), not a block --
flagging every 403 would drown real blocks in noise. 429 is always
unambiguous.

`BlockTracker` is created once per run and shared across every
HTTP-touching stage (in pipeline order: fingerprint -> wellknown ->
crawl). Once a host crosses `give_up_after` detected blocks, later stages
skip it via `should_skip` instead of re-probing a host that has already
told us to stop.
"""

from __future__ import annotations

from .models import BlockedEvent

_WAF_TITLE_MARKERS = {
    "attention required": "cloudflare",
    "just a moment": "cloudflare",
    "sorry, you have been blocked": "cloudflare",
    "request blocked": "generic_waf",
    "access was denied": "generic_waf",
}
_WAF_HEADER_VENDOR = {
    "cf-mitigated": "cloudflare",
    "cf-ray": "cloudflare",
    "x-sucuri-id": "sucuri",
    "x-akamai-transformed": "akamai",
    "x-iinfo": "incapsula",
}


def detect_block(
    status: int,
    headers: dict[str, str] | None = None,
    title: str | None = None,
) -> str | None:
    """Returns a short reason string if this response looks like a WAF
    challenge or rate limit, else None."""
    if status == 429:
        return "rate_limited_429"
    if status != 403:
        return None

    headers_lower = {k.lower(): (v or "").lower() for k, v in (headers or {}).items()}
    if "cloudflare" in headers_lower.get("server", ""):
        return "waf_block_cloudflare"
    for marker, vendor in _WAF_HEADER_VENDOR.items():
        if marker in headers_lower:
            return f"waf_block_{vendor}"

    title_lower = (title or "").lower()
    for marker, vendor in _WAF_TITLE_MARKERS.items():
        if marker in title_lower:
            return f"waf_block_{vendor}"
    return None


class BlockTracker:
    def __init__(self, give_up_after: int = 1):
        self.give_up_after = give_up_after
        self._counts: dict[str, int] = {}
        self._given_up: set[str] = set()
        self.events: list[BlockedEvent] = []

    def should_skip(self, host: str) -> bool:
        return host in self._given_up

    def record(self, host: str, reason: str, status_code: int | None = None) -> None:
        self.events.append(BlockedEvent(host=host, reason=reason, status_code=status_code))
        count = self._counts.get(host, 0) + 1
        self._counts[host] = count
        if count >= self.give_up_after:
            self._given_up.add(host)
