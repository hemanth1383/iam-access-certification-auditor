"""Certification report writers (Markdown and CSV)."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from .checks import SEVERITY_ORDER, AuditResult, Finding

CSV_COLUMNS = [
    "finding_type", "severity", "rule_id", "identity_id", "username", "display_name",
    "department", "manager", "application", "account_name", "detail", "evidence",
]

TYPE_TITLES = {
    "orphaned_account": "Orphaned Accounts",
    "stale_privileged_account": "Stale Privileged Accounts",
    "entitlement_sprawl": "Entitlement Sprawl",
    "privileged_entitlement_sprawl": "Privileged Entitlement Sprawl",
    "sod_conflict": "Separation of Duties Conflicts",
}

TYPE_ORDER = list(TYPE_TITLES)


def _cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_csv(result: AuditResult, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for finding in result.findings:
            writer.writerow(finding.as_row())


def _table(findings: list[Finding]) -> list[str]:
    lines = [
        "| Severity | Rule | Identity | Name | Department | Manager | Application | Account | Detail | Evidence |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        lines.append("| " + " | ".join(_cell(v) for v in (
            f.severity, f.rule_id or "-", f.identity_id or "-", f.display_name or "-", f.department or "-",
            f.manager or "-", f.application or "-", f.account_name or "-", f.detail, f.evidence or "-",
        )) + " |")
    return lines


def render_markdown(result: AuditResult, title: str = "Access Certification Report") -> str:
    cfg = result.config
    grouped = result.by_type()
    severity = result.by_severity()
    affected = {f.identity_id or f"account:{f.application}:{f.account_name}" for f in result.findings}

    lines = [
        f"# {title}",
        "",
        f"- Review date: {cfg.as_of.isoformat()}",
        f"- Identities reviewed: {result.identity_count}",
        f"- Entitlement assignments reviewed: {result.entitlement_count}",
        f"- Identities or accounts with findings: {len(affected)}",
        f"- Total findings: {len(result.findings)}",
        "",
        "## Review Criteria",
        "",
        "| Check | Threshold |",
        "| --- | --- |",
        "| Orphaned accounts | Terminated identity with an active account, or account without an identity |",
        f"| Stale privileged accounts | No login for more than {cfg.stale_days} days, or never logged in |",
        f"| Entitlement sprawl | More than {cfg.sprawl_threshold} distinct entitlements |",
        f"| Privileged entitlement sprawl | More than {cfg.privileged_sprawl_threshold} privileged entitlements |",
        "| Separation of Duties | Holds both sides of a rule in the SoD matrix |",
        "",
        "## Summary",
        "",
        "| Finding type | Critical | High | Medium | Low | Total |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for ftype in TYPE_ORDER:
        items = grouped.get(ftype, [])
        counts = Counter(f.severity for f in items)
        lines.append(
            f"| {TYPE_TITLES[ftype]} | {counts.get('critical', 0)} | {counts.get('high', 0)} | "
            f"{counts.get('medium', 0)} | {counts.get('low', 0)} | {len(items)} |"
        )
    lines.append(
        f"| **All findings** | {severity.get('critical', 0)} | {severity.get('high', 0)} | "
        f"{severity.get('medium', 0)} | {severity.get('low', 0)} | {len(result.findings)} |"
    )
    lines.append("")

    lines += ["## Findings by Department", "", "| Department | Findings |", "| --- | --- |"]
    dept_counts = Counter(f.department or "Unassigned" for f in result.findings)
    for dept, count in sorted(dept_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| {_cell(dept)} | {count} |")
    lines.append("")

    for ftype in TYPE_ORDER:
        items = sorted(grouped.get(ftype, []), key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.identity_id))
        lines += [f"## {TYPE_TITLES[ftype]} ({len(items)})", ""]
        if items:
            lines += _table(items)
        else:
            lines.append("No findings.")
        lines.append("")

    lines += [
        "## Certification Sign-Off",
        "",
        "| Reviewer | Role | Decision | Date | Signature |",
        "| --- | --- | --- | --- | --- |",
        "| | Application owner | | | |",
        "| | Identity governance | | | |",
        "",
    ]
    return "\n".join(lines)


def write_markdown(result: AuditResult, path: Path, title: str = "Access Certification Report") -> None:
    path.write_text(render_markdown(result, title), encoding="utf-8")
