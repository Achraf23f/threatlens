"""ThreatLens command-line interface."""

from __future__ import annotations

import argparse
from pathlib import Path

from threatlens.analyzer import analyze_files
from threatlens.reports import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description="Extract IOCs from a local text file and match a local threat feed.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser(
        "analyze", help="analyze text against a local CSV feed"
    )
    analyze.add_argument("input", type=Path, help="text, log, or incident note file")
    analyze.add_argument("--feed", required=True, type=Path, help="local CSV threat feed")
    analyze.add_argument("--json-out", help="write JSON report")
    analyze.add_argument("--html-out", help="write standalone HTML report")
    analyze.add_argument("--csv-out", help="write CSV file containing feed matches")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    for path in (args.input, args.feed):
        if not path.is_file():
            parser.error(f"file not found: {path}")

    try:
        report = analyze_files(args.input, args.feed)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    summary = report["summary"]
    print("ThreatLens analysis complete (offline mode)")
    print(f"Indicators found:          {summary['indicators_found']}")
    print(f"Feed entries loaded:       {summary['feed_entries']}")
    print(f"Matches:                   {summary['matches']}")
    print(f"High-confidence matches:   {summary['high_confidence_matches']}")

    write_reports(report, args.json_out, args.html_out, args.csv_out)
    if args.json_out:
        print(f"JSON report written: {args.json_out}")
    if args.html_out:
        print(f"HTML report written: {args.html_out}")
    if args.csv_out:
        print(f"CSV report written: {args.csv_out}")
    return 0
