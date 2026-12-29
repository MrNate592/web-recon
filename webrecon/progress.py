"""Stderr progress reporting so a multi-minute external tool call doesn't
look like a hang. Kept deliberately simple: a timestamped print for stage
boundaries, and a background heartbeat for the long blocking subprocess/
network calls where we can't observe partial progress."""

from __future__ import annotations

import sys
import threading
import time

_t0 = time.time()


def say(msg: str) -> None:
    print(f"[+{time.time() - _t0:6.1f}s] {msg}", file=sys.stderr, flush=True)


class Heartbeat:
    """Prints a 'still running' line every `interval` seconds in the
    background for the duration of a `with` block wrapping a blocking call
    (subprocess.run, urlopen, an LLM call) that gives us no other way to
    show progress."""

    def __init__(self, label: str, interval: float = 15.0) -> None:
        self.label = label
        self.interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        elapsed = 0.0
        while not self._stop.wait(self.interval):
            elapsed += self.interval
            say(f"{self.label} -- still running ({elapsed:.0f}s)...")

    def __enter__(self) -> "Heartbeat":
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self._stop.set()
