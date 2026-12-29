"""Lead generation is the only LLM call in v1 -- everything else in the
pipeline (enumerate, resolve, probe, parse) is deterministic code, by
design. Two interchangeable backends: the Anthropic API (token-billed) or
the Claude Code CLI's headless mode (subscription-billed)."""

from __future__ import annotations

import json
import subprocess

from .config import CONFIG
from .progress import Heartbeat

_LEADS_SCHEMA = {
    "type": "object",
    "properties": {
        "leads": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "target": {"type": "string"},
                    "hypothesis": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                    "priority": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                    },
                    "suggested_agent": {"type": "string"},
                },
                "required": ["id", "target", "hypothesis", "evidence", "priority"],
            },
        }
    },
    "required": ["leads"],
}

_LEADS_TOOL = {
    "name": "submit_leads",
    "description": "Submit the ranked list of recon leads you found.",
    "input_schema": _LEADS_SCHEMA,
}

_SYSTEM_PROMPT = """You are the lead-generation stage of an authorized web \
recon pipeline. You are given a structured, already-deduplicated summary of \
hosts, services, and crawled endpoints discovered for a scoped target -- \
never raw tool output. The endpoint list may be truncated (check \
endpoints_total_count); draw conclusions about scale from the count, not \
just the sample. Your job is to point out what looks worth a human or a \
follow-up agent testing next: unusual tech/version combos, admin-looking \
panels, exposed API specs or parameterized endpoints, endpoints only found \
via JS parsing (source="js", often less protected than the crawled UI), \
inconsistent environments (e.g. a staging host running different software \
than prod), and anything that stands out from the rest of the surface. You \
do not test or exploit anything yourself -- only hypothesize and cite the \
evidence you were given. Every lead's evidence must reference specific \
items from the input (host names, status codes, tech strings, endpoint \
URLs). If nothing stands out, submit an empty list rather than inventing \
leads."""


def _user_prompt(summary: dict, max_leads: int) -> str:
    return (
        f"Recon summary (JSON):\n{json.dumps(summary, indent=2)}\n\n"
        f"Submit at most {max_leads} leads, highest priority first."
    )


def _generate_leads_api(summary: dict, max_leads: int) -> list[dict]:
    import anthropic  # only needed for this backend

    client = anthropic.Anthropic()
    with Heartbeat(f"Anthropic API call ({CONFIG.anthropic_model})"):
        message = client.messages.create(
            model=CONFIG.anthropic_model,
            max_tokens=4096,
            system=_SYSTEM_PROMPT,
            tools=[_LEADS_TOOL],
            tool_choice={"type": "tool", "name": "submit_leads"},
            messages=[{"role": "user", "content": _user_prompt(summary, max_leads)}],
        )
    for block in message.content:
        if block.type == "tool_use" and block.name == "submit_leads":
            return block.input.get("leads", [])
    return []


def _generate_leads_claude_code(summary: dict, max_leads: int) -> list[dict]:
    """Shells out to the Claude Code CLI's headless mode (`claude -p`) with
    --json-schema for schema-validated structured output, so lead generation
    bills against a Claude Code subscription instead of per-token API
    credits. No ANTHROPIC_API_KEY needed -- just `claude auth login` once."""
    cmd = [
        CONFIG.claude_cli_bin,
        "-p",
        _user_prompt(summary, max_leads),
        "--system-prompt",
        _SYSTEM_PROMPT,
        "--output-format",
        "json",
        "--json-schema",
        json.dumps(_LEADS_SCHEMA),
        "--tools",
        "",  # no file/bash/web access -- this is a pure reasoning call
        "--model",
        CONFIG.claude_cli_model,
    ]
    if CONFIG.claude_cli_max_budget_usd:
        cmd += ["--max-budget-usd", CONFIG.claude_cli_max_budget_usd]

    try:
        with Heartbeat(f"claude -p call ({CONFIG.claude_cli_model})"):
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=CONFIG.claude_cli_timeout_sec
            )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"claude -p timed out after {CONFIG.claude_cli_timeout_sec}s") from exc
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"{CONFIG.claude_cli_bin!r} not found -- install Claude Code or set "
            "WEBRECON_CLAUDE_BIN to its full path"
        ) from exc

    if proc.returncode != 0:
        detail = proc.stderr[:300].strip() or proc.stdout[:300].strip() or "(no output on stdout or stderr)"
        raise RuntimeError(f"claude -p exited {proc.returncode}: {detail}")

    data = json.loads(proc.stdout)
    if data.get("is_error"):
        raise RuntimeError(f"claude -p reported an error: {str(data.get('result'))[:300]}")

    structured = data.get("structured_output")
    if structured is None:
        raise RuntimeError("claude -p returned no structured_output")
    return structured.get("leads", [])


def generate_leads(summary: dict, max_leads: int) -> list[dict]:
    if CONFIG.llm_backend == "claude_code":
        return _generate_leads_claude_code(summary, max_leads)
    return _generate_leads_api(summary, max_leads)
