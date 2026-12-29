"""Subprocess wrapper that every external tool call goes through.

Two things are non-negotiable and live here instead of in each stage module:
1. A scope check on the target before the process ever starts.
2. A shared RunBudget so one slow/huge target can't let the whole pipeline
   run away (caps wall-clock time and host count, per the spec's "runaway
   loops" pitfall).
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field

from .scope import Scope


class ScopeViolation(Exception):
    pass


class BudgetExceeded(Exception):
    pass


@dataclass
class RunBudget:
    max_hosts: int
    max_wall_clock_sec: int
    _started_at: float = field(default_factory=time.time)
    _hosts_seen: set[str] = field(default_factory=set)

    def check_time(self) -> None:
        if time.time() - self._started_at > self.max_wall_clock_sec:
            raise BudgetExceeded(
                f"wall-clock budget of {self.max_wall_clock_sec}s exceeded"
            )

    def charge_host(self, host: str) -> None:
        self.check_time()
        if host not in self._hosts_seen:
            if len(self._hosts_seen) >= self.max_hosts:
                raise BudgetExceeded(f"host cap of {self.max_hosts} exceeded")
            self._hosts_seen.add(host)


@dataclass
class ToolResult:
    tool: str
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False


def binary_available(name: str) -> bool:
    return shutil.which(name) is not None


def harden_with_os_timeout(cmd: list[str], hard_timeout_sec: int, kill_after_sec: int = 10) -> list[str]:
    """Prefixes `cmd` with the `timeout` coreutil so there's a hard,
    OS-level deadline independent of Python's own scheduling. A cooperative
    limit (a tool's own duration flag, or subprocess.run's own `timeout=`)
    can fail to fire in time when the system is already thrashing under
    memory pressure -- exactly the condition a runaway subprocess creates --
    because Python's own timeout-checking needs the interpreter to get
    scheduled too. `timeout` runs as an independent process whose only job
    is to send the signal on schedule. Falls back to `cmd` unchanged if
    `timeout` isn't on PATH."""
    if not shutil.which("timeout"):
        return cmd
    return ["timeout", f"--kill-after={kill_after_sec}", f"{hard_timeout_sec}s", *cmd]


def verify_tool_signature(binary: str, markers: list[str], version_flag: str = "-version") -> bool:
    """Guards against a PATH collision where a *different* tool answers to
    the expected name (seen in practice: Python's `httpx` HTTP client
    shadowing ProjectDiscovery's `httpx` recon tool). Runs `binary
    version_flag` and checks the output for any of `markers`."""
    try:
        proc = subprocess.run(
            [binary, version_flag], capture_output=True, text=True, timeout=10
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    combined = (proc.stdout + proc.stderr).lower()
    return any(marker.lower() in combined for marker in markers)


def run_tool(
    cmd: list[str],
    *,
    tool: str,
    target_host: str,
    scope: Scope,
    budget: RunBudget,
    timeout: int,
) -> ToolResult:
    """Run an external CLI tool against `target_host`, enforcing scope and
    budget first. Raises ScopeViolation / BudgetExceeded instead of running
    anything out of bounds."""
    if not scope.is_domain_in_scope(target_host) and not scope.is_ip_in_scope(target_host):
        raise ScopeViolation(f"{target_host!r} is not in scope -- refusing to run {tool}")
    budget.charge_host(target_host)

    start = time.time()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return ToolResult(
            tool=tool,
            cmd=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_sec=time.time() - start,
        )
    except subprocess.TimeoutExpired as exc:
        return ToolResult(
            tool=tool,
            cmd=cmd,
            returncode=-1,
            stdout=exc.stdout or "",
            stderr=exc.stderr or "",
            duration_sec=time.time() - start,
            timed_out=True,
        )
