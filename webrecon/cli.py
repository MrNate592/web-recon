from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .pipeline import run
from .preflight import run_preflight_check
from .report import render_summary
from .scope import Scope, ScopeError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="webrecon", description=__doc__)
    parser.add_argument("--scope", required=True, help="Path to a scope JSON file")
    parser.add_argument("--out", default="output/result.json", help="Where to write the result")
    parser.add_argument(
        "--skip-leads", action="store_true", help="Skip the LLM lead-generation stage"
    )
    args = parser.parse_args(argv)

    try:
        scope = Scope.from_file(args.scope)
    except (ScopeError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: invalid scope file: {exc}", file=sys.stderr)
        return 1

    run_preflight_check()

    result = run(scope, skip_leads=args.skip_leads)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    print(
        f"hosts={len(result.hosts)} services={len(result.services)} "
        f"leads={len(result.leads)} errors={len(result.meta.errors)} -> {out_path}"
    )
    summary = render_summary(result)
    if summary:
        print()
        print(summary)
    for err in result.meta.errors:
        print(f"  ! {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
