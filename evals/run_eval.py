#!/usr/bin/env python3
"""Run the golden eval set against the local OmniLab fixture.

Usage:
    python3 evals/run_eval.py [--llm openai:gpt-4o-mini] [--out eval-report.json]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ombh.evals import format_eval_summary, run_eval  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="OmniBugHunter golden eval set")
    parser.add_argument("--llm", default="", help="comma separated provider:model list for AI triage")
    parser.add_argument("--checks", default="", help="comma separated subset of checks")
    parser.add_argument("--safe-only", action="store_true", help="run passive checks only")
    parser.add_argument("--out", default="", help="write the full JSON report to this path")
    args = parser.parse_args()
    models = [m.strip() for m in args.llm.split(",") if m.strip()] or None
    checks = [c.strip() for c in args.checks.split(",") if c.strip()] or None
    report = run_eval(active=not args.safe_only, checks=checks, llm_models=models, log=lambda m: print(m, file=sys.stderr), out_path=args.out or None)
    print(format_eval_summary(report))
    s = report["scanner"]
    ok = s["false_negatives"] == 0 and s["controls_passed"] and s["precision"] >= 0.95
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
