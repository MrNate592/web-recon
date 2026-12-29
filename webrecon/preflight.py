"""Startup check: confirms every external tool the real pipeline can shell
out to (subfinder, httpx, naabu, katana, ffuf, gau, uncover, vulnx) is actually on PATH --
and, reusing the same signature markers each stage already checks with,
that the binary answering to that name is really the right tool and not a
PATH collision (seen in practice: Python's own `httpx` HTTP client
shadowing ProjectDiscovery's `httpx` recon tool).

Purely diagnostic, never a gate: every stage already handles a missing or
misidentified tool gracefully (skips that stage, records an error, keeps
going), so this never blocks a run -- it just surfaces which stages are
about to be skipped *before* the run spends time getting there, instead of
only finding out from `meta.errors` at the end. A no-op under --dry-run,
which never shells out to any of these.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass

from .config import CONFIG as _DEFAULT_CONFIG
from .progress import say
from .toolrunner import verify_tool_signature


@dataclass(frozen=True)
class ToolSpec:
    label: str
    bin_path: str
    used_by: str
    signature_markers: tuple[str, ...] | None  # None: no stage verifies this one's signature either
    version_flag: str = "-version"


@dataclass(frozen=True)
class ToolCheckResult:
    spec: ToolSpec
    found: bool
    signature_ok: bool | None  # None when not found, or the tool has no signature check
    path: str | None


def _tool_specs(config) -> list[ToolSpec]:
    return [
        ToolSpec("subfinder", config.subfinder_bin, "asset discovery", None),
        ToolSpec("httpx", config.httpx_bin, "service fingerprinting", ("projectdiscovery", "httpx version")),
        ToolSpec("naabu", config.naabu_bin, "port scanning", ("projectdiscovery", "naabu version")),
        ToolSpec("katana", config.katana_bin, "crawling", ("projectdiscovery", "katana version")),
        ToolSpec("ffuf", config.ffuf_bin, "directory/file brute-forcing", ("ffuf",), version_flag="-V"),
        ToolSpec("gau", config.gau_bin, "historical endpoint discovery", ("gau",), version_flag="--version"),
        ToolSpec("uncover", config.uncover_bin, "broader external discovery", ("projectdiscovery", "uncover")),
        ToolSpec(
            "vulnx",
            config.vulnx_bin,
            "CVE correlation",
            ("vulnx", "projectdiscovery", "securitycontext"),
            version_flag="--version",
        ),
    ]


def _check_tool(spec: ToolSpec) -> ToolCheckResult:
    path = shutil.which(spec.bin_path)
    if not path:
        return ToolCheckResult(spec, found=False, signature_ok=None, path=None)
    if spec.signature_markers is None:
        return ToolCheckResult(spec, found=True, signature_ok=None, path=path)
    ok = verify_tool_signature(spec.bin_path, list(spec.signature_markers), version_flag=spec.version_flag)
    return ToolCheckResult(spec, found=True, signature_ok=ok, path=path)


def check_required_tools(config=None) -> list[ToolCheckResult]:
    config = config if config is not None else _DEFAULT_CONFIG
    return [_check_tool(spec) for spec in _tool_specs(config)]


def report(results: list[ToolCheckResult]) -> None:
    say("checking external tool dependencies...")
    for r in results:
        if not r.found:
            say(f"  [missing] {r.spec.label:<10} ({r.spec.used_by}) -- not on PATH, that stage will be skipped")
        elif r.signature_ok is False:
            say(
                f"  [bad sig] {r.spec.label:<10} ({r.spec.used_by}) -- found at {r.path}, "
                f"but doesn't look like the real {r.spec.label} -- that stage will be skipped"
            )
        else:
            say(f"  [ok]      {r.spec.label:<10} ({r.spec.used_by})")

    unavailable = sum(1 for r in results if not r.found or r.signature_ok is False)
    if unavailable:
        say(
            f"{unavailable}/{len(results)} tool(s) unavailable -- their stages will be skipped "
            "automatically; see README Setup for install instructions"
        )
    else:
        say(f"all {len(results)} external tool(s) found on PATH")


def run_preflight_check(config=None) -> list[ToolCheckResult]:
    """Checks every external binary the real pipeline can shell out to and
    prints a report. A no-op (returns []) under --dry-run, which never
    shells out to any of these -- never blocks the run either way."""
    config = config if config is not None else _DEFAULT_CONFIG
    if config.dry_run:
        return []
    results = check_required_tools(config)
    report(results)
    return results
