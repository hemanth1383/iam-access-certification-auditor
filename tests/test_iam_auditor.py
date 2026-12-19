"""Unit tests for the IAM access certification auditor."""

import csv
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from iam_auditor.checks import (  # noqa: E402
    AuditConfig,
    find_entitlement_sprawl,
    find_orphaned_accounts,
    find_sod_conflicts,
    find_stale_privileged_accounts,
    run_audit,
)
from iam_auditor.models import Dataset, InputError, load_dataset, load_entitlements, load_identities, parse_date  # noqa: E402
from iam_auditor.report import render_markdown  # noqa: E402
from iam_auditor.sod import load_sod_matrix  # noqa: E402

SAMPLES = ROOT / "samples"
AS_OF = date(2026, 12, 15)
CONFIG = AuditConfig(as_of=AS_OF)


@pytest.fixture
def dataset():
    return load_dataset(SAMPLES / "identities.csv", SAMPLES / "entitlements.csv")


@pytest.fixture
def sod_rules():
    return load_sod_matrix(ROOT / "config" / "sod_matrix.yaml")


def write(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


# ------------------------------------------------------------------ loading

def test_sample_dataset_loads(dataset):
    assert len(dataset.identities) == 12
    assert len(dataset.entitlements) == 52
    sam = dataset.identity_index()["E1003"]
    assert sam.is_terminated
    assert sam.termination_date == date(2026, 10, 30)


def test_json_exports_are_supported(tmp_path):
    ids = write(tmp_path / "ids.json", json.dumps({"records": [
        {"id": "U1", "login": "uone", "status": "Terminated", "termination_date": "10/01/2026"},
    ]}))
    ents = write(tmp_path / "ents.json", json.dumps([
        {"user_id": "U1", "app": "Okta", "group": "Everyone", "is_privileged": "yes", "last_logon": "2026-09-01T10:00:00Z"},
    ]))
    identities = load_identities(ids)
    entitlements = load_entitlements(ents)
    assert identities[0].is_terminated and identities[0].username == "uone"
    assert entitlements[0].privileged and entitlements[0].last_login == date(2026, 9, 1)


def test_column_aliases_in_csv(tmp_path):
    path = write(tmp_path / "iiq.csv", "Employee ID,Account Name,Source,Role,Status\nE9,e9acct,SAP,AP_CLERK,enabled\n")
    ent = load_entitlements(path)[0]
    assert (ent.identity_id, ent.application, ent.entitlement, ent.account_status) == ("E9", "SAP", "AP_CLERK", "enabled")


def test_missing_identity_id_raises(tmp_path):
    path = write(tmp_path / "bad.csv", "username,status\nnoid,Active\n")
    with pytest.raises(InputError):
        load_identities(path)


def test_invalid_date_raises():
    with pytest.raises(InputError):
        parse_date("not-a-date")


def test_missing_file_raises(tmp_path):
    with pytest.raises(InputError):
        load_identities(tmp_path / "nope.csv")


# ------------------------------------------------------------------- checks

def test_orphaned_accounts(dataset):
    findings = find_orphaned_accounts(dataset)
    accounts = {(f.identity_id, f.application, f.account_name) for f in findings}
    assert ("E1003", "Active Directory", "spatel") in accounts
    assert ("E1003", "Okta", "spatel") in accounts
    assert ("E1006", "Workday", "tkim.hr") in accounts
    assert ("", "Active Directory", "svc_backup_old") in accounts
    # Disabled accounts and disabled AD account of terminated contractor are not active access.
    assert ("E1003", "AWS IAM", "spatel") not in accounts
    assert ("E1006", "Active Directory", "tkim") not in accounts
    assert len(findings) == 4


def test_terminated_privileged_orphan_is_critical(dataset):
    findings = find_orphaned_accounts(dataset)
    severities = {(f.account_name, f.application): f.severity for f in findings}
    assert severities[("spatel", "Okta")] == "critical"


def test_stale_privileged_accounts(dataset):
    findings = find_stale_privileged_accounts(dataset, CONFIG)
    accounts = {f.account_name for f in findings}
    assert accounts == {"rwilson", "rwilson.vpn", "svc_backup_old"}
    riley = next(f for f in findings if f.account_name == "rwilson")
    assert "153 days" in riley.detail


def test_stale_threshold_is_configurable(dataset):
    findings = find_stale_privileged_accounts(dataset, AuditConfig(as_of=AS_OF, stale_days=365))
    assert {f.account_name for f in findings} == {"rwilson.vpn"}


def test_entitlement_sprawl(dataset):
    findings = find_entitlement_sprawl(dataset, CONFIG)
    types = {(f.finding_type, f.identity_id) for f in findings}
    assert types == {("entitlement_sprawl", "E1010"), ("privileged_entitlement_sprawl", "E1010")}


def test_sod_conflicts(dataset, sod_rules):
    findings = find_sod_conflicts(dataset, sod_rules)
    assert {(f.rule_id, f.identity_id) for f in findings} == {
        ("SOD-001", "E1001"),
        ("SOD-002", "E1004"),
        ("SOD-003", "E1008"),
        ("SOD-004", "E1007"),
    }


def test_sod_ignores_disabled_accounts(sod_rules):
    ids = SAMPLES / "identities.csv"
    dataset = load_dataset(ids, SAMPLES / "entitlements.csv")
    for ent in dataset.entitlements:
        if ent.identity_id == "E1001" and ent.entitlement == "AP_PAYMENT_APPROVE":
            ent.account_status = "disabled"
    assert not [f for f in find_sod_conflicts(dataset, sod_rules) if f.identity_id == "E1001"]


def test_sod_matrix_validation(tmp_path):
    bad = write(tmp_path / "sod.yaml", "rules:\n  - id: X\n    conflicting_entitlements: [A]\n")
    with pytest.raises(InputError):
        load_sod_matrix(bad)
    dup = write(tmp_path / "dup.yaml", "rules:\n  - id: X\n    side_a: A\n    side_b: B\n  - id: X\n    side_a: C\n    side_b: D\n")
    with pytest.raises(InputError):
        load_sod_matrix(dup)


def test_full_audit_sorted_by_severity(dataset, sod_rules):
    result = run_audit(dataset, sod_rules, CONFIG)
    assert len(result.findings) == 13
    order = ["critical", "high", "medium", "low"]
    ranks = [order.index(f.severity) for f in result.findings]
    assert ranks == sorted(ranks)
    assert result.by_severity()["critical"] == 5


def test_empty_dataset_has_no_findings(sod_rules):
    result = run_audit(Dataset(), sod_rules, CONFIG)
    assert result.findings == []


# ------------------------------------------------------------------ reports

def test_markdown_report_sections(dataset, sod_rules):
    md = render_markdown(run_audit(dataset, sod_rules, CONFIG))
    for heading in ("# Access Certification Report", "## Summary", "## Orphaned Accounts (4)",
                    "## Stale Privileged Accounts (3)", "## Separation of Duties Conflicts (4)",
                    "## Certification Sign-Off"):
        assert heading in md


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "iam_auditor", *args], capture_output=True, text=True, cwd=ROOT)


def test_cli_generates_reports(tmp_path):
    proc = run_cli("--identities", "samples/identities.csv", "--entitlements", "samples/entitlements.csv",
                   "--sod-matrix", "config/sod_matrix.yaml", "--output-dir", str(tmp_path), "--as-of", "2026-12-15")
    assert proc.returncode == 0, proc.stderr
    assert "Total findings: 13" in proc.stdout
    md = tmp_path / "access_certification_report.md"
    csv_path = tmp_path / "access_certification_report.csv"
    assert md.exists() and csv_path.exists()
    with csv_path.open() as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 13
    assert rows[0]["severity"] == "critical"


def test_cli_fail_on_findings_and_bad_input(tmp_path):
    proc = run_cli("--identities", "samples/identities.csv", "--entitlements", "samples/entitlements.csv",
                   "--sod-matrix", "config/sod_matrix.yaml", "--output-dir", str(tmp_path), "--fail-on-findings")
    assert proc.returncode == 1
    bad = run_cli("--identities", "missing.csv", "--entitlements", "samples/entitlements.csv",
                  "--sod-matrix", "config/sod_matrix.yaml", "--output-dir", str(tmp_path))
    assert bad.returncode == 2
