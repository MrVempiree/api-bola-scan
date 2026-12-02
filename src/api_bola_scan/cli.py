"""CLI entry point for api-bola-scan."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import ScanError, exit_code, scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="api-bola-scan",
        description="API security tester — finds BOLA/IDOR, broken auth and "
                    "excessive data exposure with safe unauthenticated probes.",
    )
    parser.add_argument("base_url", help="Base URL of the API to test, "
                                         "e.g. https://api.example.com")
    parser.add_argument("--spec", default=None,
                        help="OpenAPI JSON spec (local file or URL) to "
                             "enumerate routes from")
    parser.add_argument("--ids", default="1,2",
                        help="Comma-separated ids to enumerate for BOLA "
                             "probes (default: 1,2)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Per-request timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=0.1,
                        help="Delay in seconds between requests "
                             "(default: 0.1)")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as JSON instead of text")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def format_text(report: dict) -> str:
    lines = [
        f"api-bola-scan {__version__} — target: {report['target']}",
        f"Routes checked: {report['routes_checked']}",
        f"Findings: {report['finding_count']} "
        f"(worst severity: {report['worst_severity']})",
        "",
    ]
    if not report["findings"]:
        lines.append("Clean — no findings.")
    for finding in report["findings"]:
        lines.append(f"[{finding['severity']}] {finding['type']} — "
                     f"{finding['path']}")
        lines.append(f"  {finding['description']}")
        if finding.get("evidence"):
            lines.append(f"  Evidence: {finding['evidence']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ids = [i.strip() for i in args.ids.split(",") if i.strip()]
    try:
        report = scan(args.base_url, spec=args.spec, ids=ids,
                      timeout=args.timeout, delay=args.delay)
    except ScanError as exc:
        print(f"error: target unreachable: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())
