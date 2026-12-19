"""Access review checks."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from .models import Dataset, Entitlement, Identity
from .sod import SodRule

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    finding_type: str
    severity: str
    identity_id: str
    username: str
    display_name: str
    department: str
    manager: str
    application: str
    account_name: str
    detail: str
    evidence: str = ""
    rule_id: str = ""

    def as_row(self) -> dict[str, str]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "identity_id": self.identity_id,
            "username": self.username,
            "display_name": self.display_name,
            "department": self.department,
            "manager": self.manager,
            "application": self.application,
            "account_name": self.account_name,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class AuditConfig:
    as_of: date
    stale_days: int = 90
    sprawl_threshold: int = 15
    privileged_sprawl_threshold: int = 3


@dataclass
class AuditResult:
    config: AuditConfig
    findings: list[Finding] = field(default_factory=list)
    identity_count: int = 0
    entitlement_count: int = 0

    def by_type(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for f in self.findings:
            grouped[f.finding_type].append(f)
        return grouped

    def by_severity(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def _base(identity: Identity | None, identity_id: str) -> dict[str, str]:
    if identity is None:
        return {"identity_id": identity_id, "username": "", "display_name": "", "department": "", "manager": ""}
    return {
        "identity_id": identity.identity_id,
        "username": identity.username,
        "display_name": identity.display_name,
        "department": identity.department,
        "manager": identity.manager,
    }


def _active_entitlements(dataset: Dataset) -> list[Entitlement]:
    return [e for e in dataset.entitlements if e.account_active]


def find_orphaned_accounts(dataset: Dataset) -> list[Finding]:
    """Terminated identities that still hold active accounts, and accounts with no identity record."""
    identities = dataset.identity_index()
    findings: list[Finding] = []
    seen_accounts: set[tuple[str, str, str]] = set()

    for ent in _active_entitlements(dataset):
        identity = identities.get(ent.identity_id) if ent.identity_id else None
        key = (ent.identity_id, ent.application, ent.account_name)
        if key in seen_accounts:
            continue

        if identity is None:
            seen_accounts.add(key)
            findings.append(Finding(
                finding_type="orphaned_account",
                severity="high",
                application=ent.application,
                account_name=ent.account_name,
                detail="Account is not linked to any identity in the identity export",
                evidence=f"identity_id='{ent.identity_id}'",
                **_base(None, ent.identity_id),
            ))
        elif identity.is_terminated:
            seen_accounts.add(key)
            term = identity.termination_date.isoformat() if identity.termination_date else "unknown"
            findings.append(Finding(
                finding_type="orphaned_account",
                severity="critical" if ent.privileged else "high",
                application=ent.application,
                account_name=ent.account_name,
                detail=f"Identity is {identity.employment_status.lower()} but the account is still active",
                evidence=f"termination_date={term}",
                **_base(identity, ent.identity_id),
            ))
    return findings


def find_stale_privileged_accounts(dataset: Dataset, config: AuditConfig) -> list[Finding]:
    """Active privileged accounts with no login for more than the configured number of days."""
    identities = dataset.identity_index()
    findings: list[Finding] = []
    checked: set[tuple[str, str, str]] = set()

    for ent in _active_entitlements(dataset):
        if not ent.privileged:
            continue
        key = (ent.identity_id, ent.application, ent.account_name)
        if key in checked:
            continue
        checked.add(key)
        identity = identities.get(ent.identity_id)

        if ent.last_login is None:
            inactive_days = None
        else:
            inactive_days = (config.as_of - ent.last_login).days

        if inactive_days is None or inactive_days > config.stale_days:
            last = ent.last_login.isoformat() if ent.last_login else "never"
            age = "never logged in" if inactive_days is None else f"inactive for {inactive_days} days"
            findings.append(Finding(
                finding_type="stale_privileged_account",
                severity="high",
                application=ent.application,
                account_name=ent.account_name,
                detail=f"Privileged account {age} (threshold {config.stale_days} days)",
                evidence=f"last_login={last}; entitlement={ent.entitlement}",
                **_base(identity, ent.identity_id),
            ))
    return findings


def find_entitlement_sprawl(dataset: Dataset, config: AuditConfig) -> list[Finding]:
    """Identities holding more entitlements, or more privileged entitlements, than the thresholds."""
    identities = dataset.identity_index()
    per_identity: dict[str, list[Entitlement]] = defaultdict(list)
    for ent in _active_entitlements(dataset):
        if ent.identity_id:
            per_identity[ent.identity_id].append(ent)

    findings: list[Finding] = []
    for identity_id, ents in per_identity.items():
        identity = identities.get(identity_id)
        if identity is not None and identity.is_terminated:
            continue
        distinct = {(e.application, e.entitlement.lower()) for e in ents}
        privileged = {(e.application, e.entitlement.lower()) for e in ents if e.privileged}
        apps = sorted({e.application for e in ents})

        if len(distinct) > config.sprawl_threshold:
            findings.append(Finding(
                finding_type="entitlement_sprawl",
                severity="medium",
                application=", ".join(apps),
                account_name="",
                detail=f"Holds {len(distinct)} entitlements across {len(apps)} applications (threshold {config.sprawl_threshold})",
                evidence=f"privileged_entitlements={len(privileged)}",
                **_base(identity, identity_id),
            ))
        if len(privileged) > config.privileged_sprawl_threshold:
            findings.append(Finding(
                finding_type="privileged_entitlement_sprawl",
                severity="high",
                application=", ".join(sorted({e.application for e in ents if e.privileged})),
                account_name="",
                detail=f"Holds {len(privileged)} privileged entitlements (threshold {config.privileged_sprawl_threshold})",
                evidence="; ".join(sorted(f"{a}:{n}" for a, n in privileged)),
                **_base(identity, identity_id),
            ))
    return findings


def _entitlement_key(ent: Entitlement) -> set[str]:
    name = ent.entitlement.strip().lower()
    return {name, f"{ent.application.strip().lower()}:{name}"}


def find_sod_conflicts(dataset: Dataset, rules: list[SodRule]) -> list[Finding]:
    """Identities whose active access matches both sides of a SoD rule."""
    identities = dataset.identity_index()
    held: dict[str, dict[str, Entitlement]] = defaultdict(dict)
    for ent in _active_entitlements(dataset):
        if not ent.identity_id:
            continue
        for key in _entitlement_key(ent):
            held[ent.identity_id][key] = ent

    findings: list[Finding] = []
    for identity_id, keys in held.items():
        identity = identities.get(identity_id)
        for rule in rules:
            match_a = [keys[k] for k in rule.side_a if k in keys]
            match_b = [keys[k] for k in rule.side_b if k in keys]
            if match_a and match_b:
                a, b = match_a[0], match_b[0]
                findings.append(Finding(
                    finding_type="sod_conflict",
                    severity=rule.severity,
                    application=f"{a.application}, {b.application}" if a.application != b.application else a.application,
                    account_name=", ".join(sorted({a.account_name, b.account_name} - {""})),
                    detail=f"{rule.name}: holds '{a.entitlement}' and '{b.entitlement}'",
                    evidence=f"{a.application}:{a.entitlement} + {b.application}:{b.entitlement}",
                    rule_id=rule.rule_id,
                    **_base(identity, identity_id),
                ))
    return findings


def run_audit(dataset: Dataset, rules: list[SodRule], config: AuditConfig) -> AuditResult:
    findings = (
        find_orphaned_accounts(dataset)
        + find_stale_privileged_accounts(dataset, config)
        + find_entitlement_sprawl(dataset, config)
        + find_sod_conflicts(dataset, rules)
    )
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.finding_type, f.identity_id, f.application))
    return AuditResult(
        config=config,
        findings=findings,
        identity_count=len(dataset.identities),
        entitlement_count=len(dataset.entitlements),
    )
