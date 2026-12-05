"""Command-line interface for the zonebound oracle.

Published by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import date
from pathlib import Path

from zonebound import ATTRIBUTION, PROJECT_URL, version_text
from zonebound.analyze import analyze
from zonebound.dataset import DatasetError, build_dataset
from zonebound.inventory import InventoryError, load_inventory
from zonebound.model import severity_rank
from zonebound.names import parse_date
from zonebound.providers import CATALOG_REFERENCE, catalog
from zonebound.report import (
    render_json,
    render_sarif,
    render_text,
    summarize,
)
from zonebound.rules import RULE_ORDER, RULES
from zonebound.zonefile import ZoneParseError, parse_zone_file

LEVELS = ("critical", "high", "medium", "low", "info")

EPILOG = (
    f"Published by {ATTRIBUTION} — {PROJECT_URL}\n"
    "Offline by design: no network calls, no external services, no local models."
)


def _zone_specs(
    args: argparse.Namespace, inventory_zones: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    specs: list[tuple[str, str]] = []
    for raw in args.zone or []:
        if "=" in raw and not Path(raw).exists():
            origin, path = raw.split("=", 1)
            specs.append((path, origin))
        else:
            specs.append((raw, ""))
    specs.extend(inventory_zones)
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, str]] = []
    for path, origin in specs:
        key = (str(Path(path).resolve()), origin.lower().rstrip("."))
        if key in seen:
            continue
        seen.add(key)
        unique.append((path, origin))
    return unique


def _emit(rendered: str, output: str | None) -> None:
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def _cmd_scan(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    specs = _zone_specs(args, inventory.zone_files)
    if not specs:
        sys.stderr.write(
            "zonebound: error: no zone files supplied; use --zone ORIGIN=PATH "
            "or an inventory with a 'zones' array\n"
        )
        return 2

    parsed = [
        parse_zone_file(path, origin=origin) for path, origin in specs
    ]
    dataset = build_dataset(parsed, inventory)
    today = parse_date(args.now) if args.now else date.today()
    findings = analyze(
        dataset,
        now=today,
        strict_unresolved=args.strict_unresolved,
    )
    if args.min_severity != "info":
        threshold = severity_rank(args.min_severity)
        findings = [
            finding
            for finding in findings
            if severity_rank(finding.severity) >= threshold
        ]

    summary = summarize(findings, dataset, args.fail_on)
    exit_code = 0 if summary["gate"]["passed"] else 1
    if args.format == "json":
        rendered = render_json(findings, summary)
    elif args.format == "sarif":
        rendered = render_sarif(findings, summary, exit_code)
    else:
        rendered = render_text(findings, summary)
    _emit(rendered, args.output)
    return exit_code


def _cmd_providers(args: argparse.Namespace) -> int:
    entries = catalog()
    if args.format == "json":
        payload = {
            "tool": {
                "name": "zonebound",
                "vendor": "Baysöz Labs",
                "contact": "baysozlabs@proton.me",
                "informationUri": PROJECT_URL,
            },
            "reference": CATALOG_REFERENCE,
            "providers": [asdict(entry) for entry in entries],
        }
        sys.stdout.write(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
        return 0
    lines = [
        version_text(),
        f"Provider fingerprints: {len(entries)} (reference: {CATALOG_REFERENCE})",
        "",
    ]
    for entry in entries:
        takeover = "takeover" if entry.takeover else "no-takeover"
        lines.append(
            f"{entry.suffix:<32} {entry.provider:<26} {entry.category:<9} {takeover}"
        )
    return _print_lines(lines)


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = [RULES[rule_id] for rule_id in RULE_ORDER]
    if args.format == "json":
        payload = {
            "tool": {
                "name": "zonebound",
                "vendor": "Baysöz Labs",
                "contact": "baysozlabs@proton.me",
                "informationUri": PROJECT_URL,
            },
            "rules": [
                {
                    "id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "description": rule.description,
                    "tags": list(rule.tags),
                }
                for rule in rules
            ],
        }
        sys.stdout.write(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
        return 0
    lines = [version_text(), f"Rules: {len(rules)}", ""]
    for rule in rules:
        lines.append(f"{rule.severity.upper():<8} {rule.id:<30} {rule.title}")
    return _print_lines(lines)


def _print_lines(lines: list[str]) -> int:
    sys.stdout.write("\n".join(lines).rstrip() + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zonebound",
        description=(
            "Offline DNS delegation and dangling-record subdomain-takeover oracle. "
            "Analyzes zone snapshots deterministically and emits text, JSON or SARIF "
            f"CI gates. Published by {ATTRIBUTION}."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=version_text()
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = subparsers.add_parser(
        "scan",
        help="analyze one or more zone files",
        description=(
            "Analyze zone snapshots for dangling records, illegal CNAME structures, "
            "delegation drift and DNSSEC/CAA gaps. "
            f"Published by {ATTRIBUTION}."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument(
        "--zone",
        action="append",
        metavar="[ORIGIN=]PATH",
        help="zone file to analyze (repeatable); optional ORIGIN anchors relative names",
    )
    scan.add_argument(
        "--inventory",
        metavar="PATH",
        help="JSON inventory with ownership, approvals, waivers and optional zone list",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--fail-on",
        choices=LEVELS,
        default="high",
        help="exit non-zero when an unwaived finding meets this severity (default: high)",
    )
    scan.add_argument(
        "--min-severity",
        choices=LEVELS,
        default="info",
        help="suppress reported findings below this severity (default: info)",
    )
    scan.add_argument(
        "--now",
        metavar="YYYY-MM-DD",
        help="evaluation date for waiver expiry (default: system date)",
    )
    scan.add_argument(
        "--strict-unresolved",
        action="store_const",
        const=True,
        default=None,
        help="also report CNAME targets absent from the offline corpus",
    )
    scan.add_argument(
        "--output",
        metavar="PATH",
        help="write the report to a file instead of stdout",
    )
    scan.set_defaults(func=_cmd_scan)

    providers = subparsers.add_parser(
        "providers",
        help="list provider takeover fingerprints",
        description=(
            f"List the curated provider fingerprint catalog. Published by {ATTRIBUTION}."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    providers.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    providers.set_defaults(func=_cmd_providers)

    rules = subparsers.add_parser(
        "rules",
        help="list the active rule pack",
        description=f"List every rule with severity and description. Published by {ATTRIBUTION}.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rules.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        result: int = args.func(args)
    except (ZoneParseError, InventoryError, DatasetError, OSError) as exc:
        sys.stderr.write(f"zonebound: error: {exc}\n")
        return 2
    except ValueError as exc:
        sys.stderr.write(f"zonebound: error: {exc}\n")
        return 2
    return result


if __name__ == "__main__":
    sys.exit(main())
