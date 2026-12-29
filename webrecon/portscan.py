"""Stage 2b: port scanning (naabu).

Finds open TCP ports across every resolved, in-scope, non-wildcard host --
the one stage that looks beyond HTTP(S). Populates `Host.ports`. Batches
all hosts into a single naabu invocation via stdin (same pattern as
subfinder/httpx) and streams its JSONL output line-by-line.

Two deliberate restrictions, both defaults, both overridable:
- Connect scan, not SYN (`-scan-type connect`) -- works without
  root/CAP_NET_RAW on a fresh VM. A SYN scan needs privileges this tool
  doesn't assume you have.
- Only the top N most common ports (`WEBRECON_PORTSCAN_TOP_PORTS`,
  default 100), not a full 1-65535 sweep -- that would make port scanning
  the loudest thing this tool does, working against the "map the surface
  quietly" goal the rest of the pipeline is built around.

Note: naabu's exact flag names and JSON field names (and the unit of
`-timeout`, ms in some versions) have drifted across releases and aren't
verified against a live install here. Check `naabu -version` / a real
run's output on the Linux VM before trusting this blindly for a specific
target.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time

from .backoff import BlockTracker
from .config import CONFIG
from .progress import say
from .scope import Scope
from .toolrunner import (
    BudgetExceeded,
    RunBudget,
    binary_available,
    harden_with_os_timeout,
    verify_tool_signature,
)


def _parse_naabu_line(line: str, errors: list[str]) -> tuple[str, int] | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        errors.append(f"could not parse naabu output line: {line[:120]!r}")
        return None

    host = data.get("host") or data.get("ip") or ""
    port = data.get("port")
    if not host or port is None:
        return None
    try:
        return host, int(port)
    except (TypeError, ValueError):
        return None


def _load_fixture() -> list[dict]:
    import importlib.resources as res

    path = res.files("webrecon").parent / "fixtures" / "naabu_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def scan_ports(
    host_names: list[str],
    scope: Scope,
    budget: RunBudget,
    errors: list[str],
    tracker: BlockTracker,
) -> dict[str, list[int]]:
    if CONFIG.dry_run:
        ports_by_host: dict[str, set[int]] = {}
        for row in _load_fixture():
            if row["host"] in host_names:
                ports_by_host.setdefault(row["host"], set()).add(int(row["port"]))
        return {h: sorted(p) for h, p in ports_by_host.items()}

    if not binary_available(CONFIG.naabu_bin):
        errors.append(f"{CONFIG.naabu_bin!r} not on PATH -- skipped port scanning")
        return {}
    if not verify_tool_signature(CONFIG.naabu_bin, ["projectdiscovery", "naabu version"]):
        errors.append(
            f"the {CONFIG.naabu_bin!r} on PATH doesn't look like ProjectDiscovery's "
            "naabu -- set WEBRECON_NAABU_BIN to the full path of the real binary "
            "(commonly ~/go/bin/naabu) -- skipped port scanning"
        )
        return {}

    in_scope: list[str] = []
    for name in host_names:
        try:
            budget.charge_host(name)
        except BudgetExceeded as exc:
            errors.append(str(exc))
            break
        if tracker.should_skip(name):
            continue
        if scope.is_domain_in_scope(name) or scope.is_ip_in_scope(name):
            in_scope.append(name)

    if not in_scope:
        return {}

    hard_timeout = CONFIG.portscan_timeout_sec
    say(
        f"port scanning {len(in_scope)} host(s) with naabu "
        f"(top {CONFIG.portscan_top_ports} ports, connect scan, hard-killed at {hard_timeout}s)..."
    )
    naabu_cmd = [
        CONFIG.naabu_bin,
        "-silent",
        "-json",
        "-top-ports", str(CONFIG.portscan_top_ports),
        "-scan-type", "connect",
        "-rate", str(CONFIG.portscan_rate_limit),
        "-c", str(CONFIG.portscan_concurrency),
    ]
    cmd = harden_with_os_timeout(naabu_cmd, hard_timeout)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        errors.append(f"could not start naabu: {exc}")
        return {}

    stderr_chunks: list[str] = []

    def _drain_stderr() -> None:
        try:
            for chunk in proc.stderr:
                stderr_chunks.append(chunk)
        except Exception:
            pass

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    try:
        proc.stdin.write("\n".join(in_scope))
        proc.stdin.close()
    except BrokenPipeError:
        pass

    ports_by_host: dict[str, set[int]] = {}
    start = time.time()
    last_report = start
    stop_reason = None
    python_side_deadline = hard_timeout + 30

    for line in proc.stdout:
        parsed = _parse_naabu_line(line, errors)
        if parsed:
            host, port = parsed
            ports_by_host.setdefault(host, set()).add(port)

        now = time.time()
        if now - last_report >= 15:
            found = sum(len(p) for p in ports_by_host.values())
            say(f"naabu scanning -- {found} open port(s) found so far ({now - start:.0f}s)...")
            last_report = now
        if now - start > python_side_deadline:
            stop_reason = "python_deadline"
            break

    if stop_reason is not None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    stderr_thread.join(timeout=5)
    stderr_tail = "".join(stderr_chunks)[-300:]

    if stop_reason == "python_deadline":
        errors.append(
            f"naabu exceeded {python_side_deadline}s in our own read loop and was stopped -- "
            "the 'timeout' coreutil wrapper should have caught this sooner; check it's on PATH"
        )
    elif proc.returncode in (124, 137):
        errors.append(
            f"naabu hit the {hard_timeout}s hard time limit and was killed "
            "(kept partial results found before then)"
        )
    elif proc.returncode not in (0, None):
        errors.append(f"naabu exited {proc.returncode}: {stderr_tail}")

    result = {h: sorted(p) for h, p in ports_by_host.items()}
    total_ports = sum(len(p) for p in result.values())
    say(f"port scanning complete: {total_ports} open port(s) across {len(result)} host(s)")
    return result
