# IAM Access Certification Auditor

A command line tool that reviews identity and entitlement exports, in the style of SailPoint IdentityIQ certification reports and Okta user and group exports, and produces an audit-ready access certification report.

It detects:

- **Orphaned accounts**: terminated identities that still have active accounts, and accounts that are not linked to any identity
- **Stale privileged accounts**: active privileged accounts with no login for more than 90 days (configurable), or that never logged in
- **Entitlement sprawl**: identities holding more entitlements than a threshold, plus a separate check for privileged entitlement sprawl
- **Separation of Duties (SoD) conflicts**: identities holding both sides of a rule from a configurable YAML matrix

## Architecture

```mermaid
flowchart LR
    I["Identity export<br/>CSV or JSON"] --> L[iam_auditor/models.py]
    E["Account and entitlement export<br/>CSV or JSON"] --> L
    M[config/sod_matrix.yaml] --> S[iam_auditor/sod.py]
    L --> C[iam_auditor/checks.py]
    S --> C
    subgraph Checks["Access review checks"]
        C1[Orphaned accounts]
        C2[Stale privileged accounts]
        C3[Entitlement sprawl]
        C4[Separation of Duties conflicts]
    end
    C --> Checks
    Checks --> W[iam_auditor/report.py]
    W --> MD[access_certification_report.md]
    W --> CSV[access_certification_report.csv]
    W -->|--fail-on-findings and findings exist| X[Exit code 1]
```

## Layout

```
iam_auditor/
  models.py    loaders for CSV and JSON exports, column alias handling
  sod.py       SoD matrix loader and validation
  checks.py    orphaned, stale, sprawl, and SoD checks
  report.py    Markdown and CSV report writers
  cli.py       command line interface
config/
  sod_matrix.yaml
samples/
  identities.csv
  entitlements.csv
  reports/     report produced from the sample data
tests/
```

## Quickstart

```bash
pip install -r requirements.txt

python -m iam_auditor \
  --identities samples/identities.csv \
  --entitlements samples/entitlements.csv \
  --sod-matrix config/sod_matrix.yaml \
  --output-dir reports \
  --as-of 2026-12-15
```

Sample run:

```
Identities reviewed: 12
Entitlement assignments reviewed: 52
SoD rules loaded: 5
  Orphaned Accounts: 4
  Stale Privileged Accounts: 3
  Entitlement Sprawl: 1
  Privileged Entitlement Sprawl: 1
  Separation of Duties Conflicts: 4
Total findings: 13
Markdown report: reports/access_certification_report.md
CSV report: reports/access_certification_report.csv
```

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `--identities` | required | Identity export, `.csv` or `.json` |
| `--entitlements` | required | Account and entitlement export, `.csv` or `.json` |
| `--sod-matrix` | required | SoD matrix in YAML |
| `--output-dir` | `reports` | Where report files are written |
| `--report-name` | `access_certification_report` | Base file name for the reports |
| `--as-of` | today | Review date used for inactivity calculations |
| `--stale-days` | `90` | Inactivity threshold for privileged accounts |
| `--sprawl-threshold` | `15` | Maximum distinct entitlements per identity |
| `--privileged-sprawl-threshold` | `3` | Maximum privileged entitlements per identity |
| `--fail-on-findings` | off | Exit with code 1 when any finding exists, for use in pipelines |

Exit codes: `0` success, `1` findings present with `--fail-on-findings`, `2` input error.

## Input formats

Column names are matched case-insensitively and common aliases are accepted, so exports from different systems usually load without renaming. Spaces in headers are treated as underscores.

| Field | Accepted column names |
| --- | --- |
| Identity ID | `identity_id`, `id`, `user_id`, `employee_id` |
| Username | `username`, `account_name`, `login`, `user_name` |
| Employment status | `employment_status`, `status`, `lifecycle_state`, `hr_status` |
| Application | `application`, `app`, `source`, `system` |
| Entitlement | `entitlement`, `entitlement_name`, `group`, `role`, `permission` |
| Privileged flag | `privileged`, `is_privileged` |
| Last login | `last_login`, `last_logon`, `last_activity` |

JSON input can be an array of records or an object with a `records`, `items`, `data`, or `Resources` array.

Employment statuses `terminated`, `inactive`, `disabled`, `separated`, and `leaver` are treated as terminated. Accounts with status `disabled` are excluded from all checks because they no longer grant access.

## SoD matrix

```yaml
rules:
  - id: SOD-001
    name: Invoice creation and payment approval
    conflicting_entitlements:
      - AP_INVOICE_CREATE
      - AP_PAYMENT_APPROVE
    severity: critical

  - id: SOD-005
    name: Identity administration and privileged access approval
    side_a:
      - SailPoint IIQ:System Administrator
      - Okta:Okta Administrators
    side_b:
      - Active Directory:Domain Admins
    severity: high
```

Each side can list one or more entitlements. An entitlement matches by name, or by `application:entitlement` when the same name exists in several systems. A conflict is reported when an identity holds at least one entitlement from each side.

## Report preview

# Access Certification Report

- Review date: 2026-12-15
- Identities reviewed: 12
- Entitlement assignments reviewed: 52
- Identities or accounts with findings: 9
- Total findings: 13

## Review Criteria

| Check | Threshold |
| --- | --- |
| Orphaned accounts | Terminated identity with an active account, or account without an identity |
| Stale privileged accounts | No login for more than 90 days, or never logged in |
| Entitlement sprawl | More than 15 distinct entitlements |
| Privileged entitlement sprawl | More than 3 privileged entitlements |
| Separation of Duties | Holds both sides of a rule in the SoD matrix |

## Summary

| Finding type | Critical | High | Medium | Low | Total |
| --- | --- | --- | --- | --- | --- |
| Orphaned Accounts | 3 | 1 | 0 | 0 | 4 |
| Stale Privileged Accounts | 0 | 3 | 0 | 0 | 3 |
| Entitlement Sprawl | 0 | 0 | 1 | 0 | 1 |
| Privileged Entitlement Sprawl | 0 | 1 | 0 | 0 | 1 |
| Separation of Duties Conflicts | 2 | 1 | 1 | 0 | 4 |
| **All findings** | 5 | 6 | 2 | 0 | 13 |

Orphaned accounts section:

| Severity | Rule | Identity | Name | Department | Manager | Application | Account | Detail | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| critical | - | E1003 | Sam Patel | Information Technology | Marcus Lee | Active Directory | spatel | Identity is terminated but the account is still active | termination_date=2026-10-30 |
| critical | - | E1003 | Sam Patel | Information Technology | Marcus Lee | Okta | spatel | Identity is terminated but the account is still active | termination_date=2026-10-30 |
| critical | - | E1006 | Taylor Kim | Human Resources | Elena Garcia | Workday | tkim.hr | Identity is terminated but the account is still active | termination_date=2026-11-14 |
| high | - | - | - | - | - | Active Directory | svc_backup_old | Account is not linked to any identity in the identity export | identity_id='' |

The full sample output is in [`samples/reports/sample_access_certification_report.md`](samples/reports/sample_access_certification_report.md) with the matching CSV.

## Tests

```bash
python -m pytest -v
```

## Sample data

All identities, accounts, and entitlements in `samples/` are synthetic and use the reserved `examplecorp.com` domain.

## CI

`.github/workflows/ci.yml` runs the test suite on Python 3.10 and 3.12 and runs the auditor against the sample data.

## License

MIT
