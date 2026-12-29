"""The output contract. Every stage writes into this shape; nothing downstream
should ever need to look at raw tool output instead of these models."""

from __future__ import annotations

import time
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class CveMatch(BaseModel):
    """A CVE correlated to a TechItem by product name only -- not a
    confirmed vulnerable-version match. See webrecon/cve.py."""

    id: str
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    is_kev: bool = False  # CISA Known Exploited Vulnerabilities catalog
    has_poc: bool = False
    summary: Optional[str] = None


class TechItem(BaseModel):
    name: str
    version: Optional[str] = None
    cves: list[CveMatch] = Field(default_factory=list)


class Host(BaseModel):
    name: str
    ips: list[str] = Field(default_factory=list)
    cdn: Optional[str] = None
    ports: list[int] = Field(default_factory=list)
    wildcard_dns: bool = False
    source: str  # e.g. "subfinder", "crtsh", "manual"


class Service(BaseModel):
    host: str
    url: str
    status: int
    title: Optional[str] = None
    tech: list[TechItem] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    tls: Optional[dict] = None
    redirect_chain: list[int] = Field(default_factory=list)  # status codes, in order followed
    screenshot_path: Optional[str] = None
    source: str


class Endpoint(BaseModel):
    url: str
    method: str = "GET"
    params: list[str] = Field(default_factory=list)
    auth_required: Optional[bool] = None
    source: str  # "crawl" | "js" | "spec" | "bruteforce" | "historical"


class Priority(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Lead(BaseModel):
    id: str
    target: str
    hypothesis: str
    evidence: list[str] = Field(default_factory=list)
    priority: Priority
    suggested_agent: Optional[str] = None


class BlockedEvent(BaseModel):
    """A WAF/rate-limit signal we backed off from instead of pushing through."""

    host: str
    reason: str
    status_code: Optional[int] = None
    timestamp: float = Field(default_factory=time.time)


class ReconMeta(BaseModel):
    started_at: float = Field(default_factory=time.time)
    finished_at: Optional[float] = None
    dry_run: bool = False
    errors: list[str] = Field(default_factory=list)
    blocked_events: list[BlockedEvent] = Field(default_factory=list)


class ReconResult(BaseModel):
    scope_domains: list[str] = Field(default_factory=list)
    hosts: list[Host] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    leads: list[Lead] = Field(default_factory=list)
    meta: ReconMeta = Field(default_factory=ReconMeta)


class InvestigationVerdict(str, Enum):
    confirmed = "confirmed"
    not_confirmed = "not_confirmed"
    inconclusive = "inconclusive"
    needs_manual_review = "needs_manual_review"


class RequestLogEntry(BaseModel):
    """One http_request tool call's audit record, whether or not it was
    actually sent -- a rejected (out-of-scope) attempt is logged too."""

    method: str
    url: str
    status: Optional[int] = None  # None when rejected pre-send or the request errored
    note: str = ""


class LeadInvestigation(BaseModel):
    lead_id: str
    verdict: InvestigationVerdict
    summary: str
    evidence: list[str] = Field(default_factory=list)
    requests_made: list[RequestLogEntry] = Field(default_factory=list)
    stopped_reason: str  # "submit_verdict" | "turn_cap" | "request_cap" | "time_cap" | "block_detected" | "api_error"


class InvestigationReport(BaseModel):
    """Output contract for investigate.py -- deliberately separate from
    ReconResult, since this tool actively tests a live target rather than
    only mapping it."""

    scope_domains: list[str] = Field(default_factory=list)
    investigations: list[LeadInvestigation] = Field(default_factory=list)
    meta: ReconMeta = Field(default_factory=ReconMeta)
