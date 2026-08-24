"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .coverage import compute_coverage
from .mapping import load_mapping
from .models import CaseResult, HarnessError, InputError, UnsupportedFeature
from .report import format_coverage, format_rule, format_run, format_scan, summarise, to_json
from .rule import load_rule
from .runner import load_cases, run_cases, scan_events

DEFAULT_CASES = "cases"
DEFAULT_CORPUS = "corpus"
FAIL_LEVELS = ("error", "fail", "slow")


def exit_code(results: Sequence[CaseResult], level: str) -> int:
    """Map a run to an exit code according to --fail-on."""
    summary = summarise(results)
    if summary["errors"]:
        return 1
    if level in {"fail", "slow"} and summary["failed"]:
        return 1
    if level == "slow" and summary["slow"]:
        return 1
    return 0


def _write(text: str, out: str | None) -> None:
    if out is None:
        print(text)
        return
    Path(out).write_text(text + "\n", encoding="utf-8")


def command_run(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    results = list(run_cases(cases, args.rules, args.mapping))
    corpus = Path(DEFAULT_CORPUS)
    coverage = compute_coverage(results, corpus if corpus.is_dir() else None)
    if args.json:
        _write(json.dumps(to_json(results, coverage), indent=2), args.out)
    else:
        _write(format_run(results, quiet=args.quiet), args.out)
    return exit_code(results, args.fail_on)


def command_check(args: argparse.Namespace) -> int:
    try:
        rule = load_rule(args.rule)
    except UnsupportedFeature as exc:
        print(f"UNSUPPORTED: {exc}")
        return 1
    print(format_rule(rule))
    return 0


def command_match(args: argparse.Namespace) -> int:
    rule = load_rule(args.rule)
    mapping = load_mapping(args.mapping)
    scan = scan_events(rule, [args.events], mapping)
    print(format_scan(scan, mapping.name))
    return 0 if scan.matches else 1


def command_coverage(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    results = list(run_cases(cases))
    print(format_coverage(compute_coverage(results, args.corpus)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-test", description="Run Sigma rules against log events"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="run a directory of test cases")
    run.add_argument("--cases", default=DEFAULT_CASES, help="case file or directory")
    run.add_argument("--rules", default=None, help="directory to resolve rule paths against")
    run.add_argument("--mapping", default=None, help="field mapping, overriding each case")
    run.add_argument("--json", action="store_true", help="emit JSON instead of text")
    run.add_argument("--out", default=None, help="write the report to this path")
    run.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=FAIL_LEVELS,
        default="fail",
        help="lowest severity that exits non-zero",
    )
    run.add_argument("--quiet", action="store_true", help="print the summary only")
    run.set_defaults(handler=command_run)

    check = subparsers.add_parser("check", help="parse one rule and print its compiled form")
    check.add_argument("--rule", required=True)
    check.set_defaults(handler=command_check)

    match = subparsers.add_parser("match", help="run one rule against one event file")
    match.add_argument("--rule", required=True)
    match.add_argument("--events", required=True)
    match.add_argument("--mapping", default=None)
    match.set_defaults(handler=command_match)

    coverage = subparsers.add_parser("coverage", help="compare corpus techniques with rules")
    coverage.add_argument("--cases", default=DEFAULT_CASES)
    coverage.add_argument("--corpus", default=DEFAULT_CORPUS)
    coverage.set_defaults(handler=command_coverage)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
