"""Command line interface for the IAM access certification auditor."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .checks import AuditConfig, run_audit
from .models import InputError, load_dataset, parse_date
from .report import TYPE_TITLES, write_csv, write_markdown
from .sod import load_sod_matrix


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam_auditor",
        description="Review identity and entitlement exports for orphaned accounts, stale privileged "
                    "accounts, entitlement sprawl, and Separation of Duties conflicts.",
    )
    parser.add_argument("--identities", required=True, type=Path, help="Identity export (.csv or .json)")
    parser.add_argument("--entitlements", required=True, type=Path, help="Account and entitlement export (.csv or .json)")
    parser.add_argument("--sod-matrix", required=True, type=Path, help="Separation of Duties matrix (.yaml)")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Directory for report files")
    parser.add_argument("--report-name", default="access_certification_report", help="Base name of report files")
    parser.add_argument("--as-of", help="Review date (YYYY-MM-DD); defaults to today")
    parser.add_argument("--stale-days", type=int, default=90, help="Inactivity threshold for privileged accounts")
    parser.add_argument("--sprawl-threshold", type=int, default=15, help="Maximum distinct entitlements per identity")
    parser.add_argument("--privileged-sprawl-threshold", type=int, default=3,
                        help="Maximum privileged entitlements per identity")
    parser.add_argument("--fail-on-findings", action="store_true", help="Exit with code 1 when findings exist")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        as_of = parse_date(args.as_of, "as-of") if args.as_of else date.today()
        if as_of is None:
            raise InputError("--as-of must be a date")
        if args.stale_days < 0 or args.sprawl_threshold < 0 or args.privileged_sprawl_threshold < 0:
            raise InputError("thresholds must be zero or greater")
        dataset = load_dataset(args.identities, args.entitlements)
        rules = load_sod_matrix(args.sod_matrix)
    except (InputError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    config = AuditConfig(
        as_of=as_of,
        stale_days=args.stale_days,
        sprawl_threshold=args.sprawl_threshold,
        privileged_sprawl_threshold=args.privileged_sprawl_threshold,
    )
    result = run_audit(dataset, rules, config)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    md_path = args.output_dir / f"{args.report_name}.md"
    csv_path = args.output_dir / f"{args.report_name}.csv"
    write_markdown(result, md_path)
    write_csv(result, csv_path)

    print(f"Identities reviewed: {result.identity_count}")
    print(f"Entitlement assignments reviewed: {result.entitlement_count}")
    print(f"SoD rules loaded: {len(rules)}")
    grouped = result.by_type()
    for ftype, title in TYPE_TITLES.items():
        print(f"  {title}: {len(grouped.get(ftype, []))}")
    print(f"Total findings: {len(result.findings)}")
    print(f"Markdown report: {md_path}")
    print(f"CSV report: {csv_path}")

    return 1 if args.fail_on_findings and result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
