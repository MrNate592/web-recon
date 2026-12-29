"""Entry point for investigate.py -- a separate CLI from cli.py/pipeline.py,
on purpose: this tool actively tests a live target, which is a different
and higher authorization bar than the "map, don't exploit" recon pipeline.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .investigate import run_investigation
from .models import Priority, ReconResult
from .scope import Scope, ScopeError

_DISCLAIMER = """\
================================================================================
WARNING: ACTIVE TESTING MODE
This tool sends real, live HTTP requests to the target(s) in scope, actively
attempting to confirm or exploit each lead -- this is NOT passive recon. Only
run this against a target you have explicit, confirmed authorization to
actively test, for exactly the leads/paths you intend to test.
================================================================================"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="investigate", description=__doc__)
    parser.add_argument("--input", required=True, help="Path to a ReconResult JSON (a normal run's --out file)")
    parser.add_argument("--scope", required=True, help="Path to the ORIGINAL scope JSON used for that run")
    parser.add_argument("--out", default="output/investigation.json", help="Where to write the investigation report")
    parser.add_argument("--lead-id", action="append", default=None, help="Restrict to this lead id (repeatable)")
    parser.add_argument(
        "--min-priority",
        choices=[p.value for p in Priority],
        default=None,
        help="Only investigate leads at or above this priority",
    )
    parser.add_argument(
        "--confirm-active-testing",
        action="store_true",
        help="Required. Confirms you understand this sends real requests to the live target.",
    )
    args = parser.parse_args(argv)

    print(_DISCLAIMER, file=sys.stderr)

    if not args.confirm_active_testing:
        print(
            "error: refusing to run without --confirm-active-testing -- "
            "pass it once you've confirmed active testing is authorized for this target",
            file=sys.stderr,
        )
        return 1

    try:
        recon = ReconResult(**json.loads(Path(args.input).read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: invalid --input file: {exc}", file=sys.stderr)
        return 1

    try:
        scope = Scope.from_file(args.scope)
    except (ScopeError, OSError, json.JSONDecodeError) as exc:
        print(f"error: invalid --scope file: {exc}", file=sys.stderr)
        return 1

    min_priority = Priority(args.min_priority) if args.min_priority else None

    try:
        report = run_investigation(recon, scope, lead_ids=args.lead_id, min_priority=min_priority)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    counts: dict[str, int] = {}
    for inv in report.investigations:
        counts[inv.verdict.value] = counts.get(inv.verdict.value, 0) + 1
    summary = " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(
        f"investigated={len(report.investigations)} {summary} "
        f"errors={len(report.meta.errors)} -> {out_path}"
    )
    for err in report.meta.errors:
        print(f"  ! {err}", file=sys.stderr)
    return 0
