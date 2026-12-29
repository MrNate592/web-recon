"""Active lead investigation -- a separate, higher-risk tool from the recon
pipeline (pipeline.py / cli.py / ReconResult). Those are deliberately
"map, don't exploit"; this tool is the opposite: it takes the `leads` a
normal run produced and spawns one real multi-turn agentic loop per lead
that actively sends requests to the live target to confirm or refute it.
Only appropriate when active testing is explicitly authorized for the
engagement -- see investigate_cli.py's --confirm-active-testing gate and
disclaimer, which is the only place that authorization is checked.

Safety posture, enforced in code, not just prompted:
- The model never gets raw network access. It gets exactly two tools that
  touch the network -- `http_request` and `test_injection` (see
  injection.py) -- plus `submit_verdict`. Both network tools' *executors*,
  not the model, check every URL against the shared `Scope` before
  anything is sent (via `http_probe.send_request`, shared by both). An
  out-of-scope URL is rejected with an observation; no request is made.
- `test_injection` (deterministic XSS/SQLi payload + baseline-diff
  probing, see injection.py) is additionally restricted to GET/POST --
  PUT/PATCH/DELETE are rejected before any request is sent -- and every
  one of its sub-requests counts against the same per-lead request
  budget as `http_request`, so it isn't a free/uncounted way to probe.
- Redirects are never auto-followed (a 3xx comes back as-is) so a
  follow-up hop is always its own separately scope-checked call.
- Every response is run through the same `backoff.detect_block` every
  other HTTP-touching stage uses; a detected WAF/rate-limit block ends
  that lead's investigation immediately with `needs_manual_review`,
  the same "back off, don't push through" posture as the rest of the
  pipeline.
- Hard per-lead caps on requests, turns, and wall-clock time -- all three
  checked independently, any one of them ends the loop.
- The system prompt instructs the model to prefer non-destructive
  confirmation and to stop and hand off to a human rather than perform
  anything destructive/irreversible -- but that's a prompted behavior,
  not a code-enforced one, unlike the points above.

Only the "api" backend (direct Anthropic SDK tool-use loop) is supported.
`CONFIG.llm_backend == "claude_code"` raises immediately: Claude Code
CLI's headless mode has no equivalent of "one custom scoped tool plus a
real multi-turn loop" -- its own built-in tools are either unrestricted
shell access (Bash) or don't give the raw request/header/body control
and Scope-enforcement this needs (WebFetch). Not a bug -- a v1 decision.
"""

from __future__ import annotations

import json
import time

from .backoff import BlockTracker
from .config import CONFIG
from .http_probe import OPENER as _OPENER
from .http_probe import send_request
from .injection import run_injection_probe
from .models import (
    InvestigationReport,
    InvestigationVerdict,
    Lead,
    LeadInvestigation,
    Priority,
    ReconMeta,
    ReconResult,
    RequestLogEntry,
)
from .progress import Heartbeat, say
from .scope import Scope

_PRIORITY_ORDER = {Priority.low: 0, Priority.medium: 1, Priority.high: 2, Priority.critical: 3}

_HTTP_REQUEST_TOOL = {
    "name": "http_request",
    "description": (
        "Send one real HTTP request to a URL within the authorized scope and "
        "observe the live response. Every call is scope-checked before "
        "anything is sent -- a URL outside the authorized scope is rejected "
        "with an error and no request is made. Redirects are NOT followed "
        "automatically: a 3xx response comes back to you as-is (status + "
        "Location header) so you can decide whether to follow it with a new, "
        "separately scope-checked call. Prefer the least invasive request "
        "that can still confirm or refute the hypothesis -- you have a "
        "limited number of requests and turns for this lead, so don't repeat "
        "an identical request."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
            },
            "url": {"type": "string", "description": "Full URL; must be within the authorized scope."},
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional extra request headers.",
            },
            "body": {"type": "string", "description": "Optional raw request body."},
        },
        "required": ["method", "url"],
    },
}

_TEST_INJECTION_TOOL = {
    "name": "test_injection",
    "description": (
        "Deterministically probe ONE parameter on a URL for reflected-XSS and SQL-injection "
        "signals: sends a baseline request plus a handful of crafted payloads (an HTML/script "
        "canary for XSS; a syntax-breaking quote, and a true/false boolean pair for SQLi), then "
        "diffs each response against the baseline and checks for known DB error signatures -- "
        "returning a structured summary instead of a raw response body for you to eyeball. "
        "Costs multiple requests from your shared per-lead request budget (up to 5), so use it "
        "once or twice per lead, not per guess. GET and POST only -- PUT/PATCH/DELETE are "
        "rejected, since this tool is for read-only signal detection, not state changes. A "
        "signal (reflected, DB error, boolean mismatch) is evidence to weigh, not automatic "
        "confirmation -- still apply the same non-destructive judgment as with http_request."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": (
                    "Full URL to test; must be within the authorized scope. Keep any other "
                    "legitimate query params as-is -- only `param` gets overwritten with test payloads."
                ),
            },
            "method": {"type": "string", "enum": ["GET", "POST"]},
            "param": {
                "type": "string",
                "description": "Name of the query (GET) or form-encoded body (POST) parameter to fuzz.",
            },
            "body": {
                "type": "string",
                "description": (
                    "For POST: the base form-urlencoded body (other fields), if any. The baseline "
                    "request is sent with this body completely unmodified."
                ),
            },
        },
        "required": ["url", "method", "param"],
    },
}

_SUBMIT_VERDICT_TOOL = {
    "name": "submit_verdict",
    "description": (
        "Submit your final verdict for this lead and end the investigation. "
        "Call this once you have enough evidence either way, or as soon as "
        "confirming the hypothesis would require a destructive or high-impact "
        "action you should not perform autonomously."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["confirmed", "not_confirmed", "inconclusive", "needs_manual_review"],
            },
            "summary": {"type": "string"},
            "evidence": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["verdict", "summary", "evidence"],
    },
}

_SYSTEM_PROMPT = """You are investigating ONE specific recon lead against a live, real target, \
in an engagement where active testing has been explicitly authorized. Use `http_request` and/or \
`test_injection` to send the minimum number of real requests needed to confirm, refute, or \
determine you cannot determine the hypothesis -- then call `submit_verdict` to end the \
investigation.

Rules, in order of importance:
1. Every request is scope-checked before anything is sent; a URL outside the authorized scope is \
rejected and costs you a turn. Only target the lead's own target, or a natural extension of it \
(a sibling path on the same host).
2. Prefer the least invasive request that can still confirm the hypothesis: GET/HEAD before \
POST/PUT/DELETE, a single benign input before a crafted payload, reading before writing.
3. If the hypothesis concerns a reflected or database-backed parameter (search boxes, API query \
params, login/form fields), prefer `test_injection` over hand-crafting XSS/SQLi payloads yourself \
via `http_request` -- it already diffs against a calibrated baseline and checks for recognized \
signal patterns, which is more reliable than judging one raw response by eye. It costs several \
requests from the same budget per call, so use it once or twice per lead, not per guess, and treat \
a reported signal as evidence to weigh (e.g. check the response's content type actually makes a \
reflected payload executable) -- not an automatic "confirmed" verdict.
4. NEVER perform an action that would modify or delete another user's real data, create a \
persistent side effect (sending an email, charging a card, creating an account you can't remove), \
or risk service disruption.
5. If confirming the hypothesis would require a destructive, irreversible, or \
authorization-ambiguous action, STOP -- do not perform it. Call `submit_verdict` with \
verdict="needs_manual_review" and describe in `summary` exactly what a human should try instead \
and why you stopped short.
6. If a response looks like a WAF challenge or rate limit, the tool ends your investigation \
automatically with `needs_manual_review` -- you don't need to retry it.
7. You have a hard cap on both requests and turns for this lead. Budget them -- don't explore \
broadly when the lead already gives you a specific hypothesis.
8. Every `submit_verdict` must cite evidence from requests you actually made this session -- \
treat the recon-stage evidence you're given as an unverified hypothesis, not a fact."""


def _user_prompt(lead: Lead) -> str:
    evidence = "\n".join(f"- {e}" for e in lead.evidence) or "(none)"
    return (
        f"Lead id: {lead.id}\n"
        f"Target: {lead.target}\n"
        f"Hypothesis: {lead.hypothesis}\n"
        f"Priority: {lead.priority.value}\n"
        f"Evidence from the recon stage (unverified):\n{evidence}\n\n"
        "Investigate this lead now."
    )


def _execute_http_request(
    tool_input: dict,
    scope: Scope,
    tracker: BlockTracker,
) -> tuple[str, str | None, RequestLogEntry]:
    """Returns (observation_text_for_model, block_reason_or_None, log_entry).
    Never raises -- rejection, a network failure, and a detected block are
    all represented in the return value so the caller decides how to react,
    rather than this function deciding control flow for the loop."""
    method = (tool_input.get("method") or "GET").upper()
    url = tool_input.get("url") or ""
    headers = tool_input.get("headers") or {}
    body = tool_input.get("body")

    resp, error, block_reason, log_entry = send_request(
        method, url, scope, tracker, headers=headers, body=body, timeout=CONFIG.investigate_http_timeout_sec
    )

    if error:
        return f"ERROR: {error}", None, log_entry

    if block_reason:
        return (
            f"status={resp.status}\nBLOCK DETECTED ({block_reason}) -- investigation of this lead is stopping.",
            block_reason,
            log_entry,
        )

    body_text = resp.body.decode("utf-8", errors="replace")
    excerpt = body_text[: CONFIG.investigate_max_response_body_chars]
    header_lines = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:20])
    observation = f"status={resp.status}\nheaders:\n{header_lines}\nbody (truncated to {len(excerpt)} chars):\n{excerpt}"
    return observation, None, log_entry


def _verdict(
    lead: Lead,
    requests_made: list[RequestLogEntry],
    verdict: str,
    summary: str,
    evidence: list[str],
    stopped_reason: str,
) -> LeadInvestigation:
    return LeadInvestigation(
        lead_id=lead.id,
        verdict=InvestigationVerdict(verdict),
        summary=summary,
        evidence=evidence,
        requests_made=requests_made,
        stopped_reason=stopped_reason,
    )


def _investigate_lead_live(lead: Lead, scope: Scope, errors: list[str]) -> LeadInvestigation:
    import anthropic

    client = anthropic.Anthropic()
    messages: list[dict] = [{"role": "user", "content": _user_prompt(lead)}]
    tracker = BlockTracker(give_up_after=1)
    requests_made: list[RequestLogEntry] = []
    request_count = 0
    turn = 0
    lead_start = time.monotonic()

    say(f"investigating lead {lead.id} ({lead.priority.value})...")

    while True:
        turn += 1
        if turn > CONFIG.investigate_max_turns_per_lead:
            return _verdict(
                lead, requests_made, "needs_manual_review",
                "Turn cap reached before a verdict was reached.", [], "turn_cap",
            )
        if time.monotonic() - lead_start > CONFIG.investigate_timeout_per_lead_sec:
            return _verdict(
                lead, requests_made, "needs_manual_review",
                "Wall-clock budget for this lead was exceeded.", [], "time_cap",
            )

        try:
            with Heartbeat(f"investigating lead {lead.id} (turn {turn})"):
                response = client.messages.create(
                    model=CONFIG.investigate_model,
                    max_tokens=4096,
                    system=_SYSTEM_PROMPT,
                    tools=[_HTTP_REQUEST_TOOL, _TEST_INJECTION_TOOL, _SUBMIT_VERDICT_TOOL],
                    tool_choice={"type": "auto", "disable_parallel_tool_use": True},
                    messages=messages,
                )
        except Exception as exc:
            errors.append(f"lead {lead.id}: Anthropic API error: {exc}")
            return _verdict(
                lead, requests_made, "needs_manual_review",
                f"Stopped due to an API error: {exc}", [], "api_error",
            )

        messages.append({"role": "assistant", "content": response.content})
        tool_uses = [block for block in response.content if block.type == "tool_use"]

        if not tool_uses:
            messages.append({
                "role": "user",
                "content": (
                    "You did not call a tool this turn. Call http_request or test_injection to "
                    "gather more evidence, or submit_verdict to conclude."
                ),
            })
            continue

        call = tool_uses[0]  # parallel tool use is disabled -- at most one per turn

        if call.name == "submit_verdict":
            inp = call.input
            return LeadInvestigation(
                lead_id=lead.id,
                verdict=InvestigationVerdict(inp["verdict"]),
                summary=inp["summary"],
                evidence=inp.get("evidence", []),
                requests_made=requests_made,
                stopped_reason="submit_verdict",
            )

        if call.name == "test_injection":
            if request_count >= CONFIG.investigate_max_requests_per_lead:
                return _verdict(
                    lead, requests_made, "needs_manual_review",
                    "Request cap reached before a verdict was reached.", [], "request_cap",
                )
            remaining = CONFIG.investigate_max_requests_per_lead - request_count
            observation, block_reason, sub_logs = run_injection_probe(
                call.input.get("url", ""),
                call.input.get("method", "GET"),
                call.input.get("param", ""),
                scope,
                tracker,
                body=call.input.get("body"),
                timeout=CONFIG.investigate_http_timeout_sec,
                remaining_requests=remaining,
            )
            requests_made.extend(sub_logs)
            request_count += len(sub_logs)

            if block_reason:
                return _verdict(
                    lead, requests_made, "needs_manual_review",
                    f"Stopped: detected a block ({block_reason}) during injection probe.",
                    [f"{log.method} {log.url} -> status {log.status}, {block_reason}" for log in sub_logs if log.status],
                    "block_detected",
                )

            messages.append({
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": call.id,
                    "content": observation,
                    "is_error": observation.startswith("ERROR"),
                }],
            })
            continue

        # call.name == "http_request"
        would_execute = scope.is_url_in_scope(call.input.get("url", ""))
        if would_execute and request_count >= CONFIG.investigate_max_requests_per_lead:
            return _verdict(
                lead, requests_made, "needs_manual_review",
                "Request cap reached before a verdict was reached.", [], "request_cap",
            )

        observation, block_reason, log_entry = _execute_http_request(call.input, scope, tracker)
        requests_made.append(log_entry)
        if would_execute:
            request_count += 1

        if block_reason:
            return _verdict(
                lead, requests_made, "needs_manual_review",
                f"Stopped: detected a block ({block_reason}).",
                [f"{log_entry.method} {log_entry.url} -> status {log_entry.status}, {block_reason}"],
                "block_detected",
            )

        messages.append({
            "role": "user",
            "content": [{
                "type": "tool_result",
                "tool_use_id": call.id,
                "content": observation,
                "is_error": observation.startswith("ERROR"),
            }],
        })


def _load_fixture() -> dict:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "investigation_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _dry_run_investigate(leads: list[Lead], errors: list[str]) -> list[LeadInvestigation]:
    by_id = {item["lead_id"]: item for item in _load_fixture().get("investigations", [])}
    out: list[LeadInvestigation] = []
    for lead in leads:
        item = by_id.get(lead.id)
        if item is None:
            errors.append(f"dry-run: no fixture transcript for lead id {lead.id!r} -- skipped")
            continue
        try:
            out.append(LeadInvestigation(**item))
        except Exception as exc:
            errors.append(f"dry-run: malformed fixture entry for lead {lead.id!r}: {exc}")
    return out


def _filter_leads(
    leads: list[Lead],
    lead_ids: list[str] | None,
    min_priority: Priority | None,
) -> list[Lead]:
    out = leads
    if lead_ids:
        wanted = set(lead_ids)
        out = [lead for lead in out if lead.id in wanted]
    if min_priority is not None:
        threshold = _PRIORITY_ORDER[min_priority]
        out = [lead for lead in out if _PRIORITY_ORDER[lead.priority] >= threshold]
    return out


def run_investigation(
    recon: ReconResult,
    scope: Scope,
    *,
    lead_ids: list[str] | None = None,
    min_priority: Priority | None = None,
) -> InvestigationReport:
    if CONFIG.llm_backend == "claude_code":
        raise RuntimeError(
            "investigate.py does not support WEBRECON_LLM_BACKEND=claude_code yet -- "
            "the Claude Code CLI's headless mode has no equivalent of a single custom "
            "scoped tool plus a real multi-turn tool-use loop the way the Anthropic "
            "SDK's messages.create does, and its own built-in tools (Bash, WebFetch) are "
            "either unrestricted shell access or don't give the raw request/header/body "
            "control and Scope-enforcement this tool needs for safe active testing. "
            "Set WEBRECON_LLM_BACKEND=api to use investigate.py."
        )

    started_at = time.time()
    errors: list[str] = []
    targets = _filter_leads(recon.leads, lead_ids, min_priority)
    say(f"starting investigation: {len(targets)}/{len(recon.leads)} lead(s) selected")

    if CONFIG.dry_run:
        investigations = _dry_run_investigate(targets, errors)
    else:
        investigations = [_investigate_lead_live(lead, scope, errors) for lead in targets]

    say(f"investigation complete: {len(investigations)} lead(s), {len(errors)} error(s)")
    return InvestigationReport(
        scope_domains=scope.domains,
        investigations=investigations,
        meta=ReconMeta(
            started_at=started_at,
            finished_at=time.time(),
            dry_run=CONFIG.dry_run,
            errors=errors,
        ),
    )
