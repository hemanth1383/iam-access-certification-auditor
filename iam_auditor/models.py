"""Data model and loaders for identity and entitlement exports."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

IDENTITY_COLUMNS = {
    "identity_id": ("identity_id", "id", "user_id", "employee_id"),
    "username": ("username", "account_name", "login", "user_name"),
    "display_name": ("display_name", "name", "full_name"),
    "email": ("email", "email_address"),
    "department": ("department", "dept"),
    "manager": ("manager", "manager_name"),
    "employment_status": ("employment_status", "status", "lifecycle_state", "hr_status"),
    "termination_date": ("termination_date", "end_date", "term_date"),
    "identity_type": ("identity_type", "user_type", "type"),
}

ENTITLEMENT_COLUMNS = {
    "identity_id": ("identity_id", "user_id", "employee_id"),
    "account_name": ("account_name", "account", "native_identity"),
    "application": ("application", "app", "source", "system"),
    "entitlement": ("entitlement", "entitlement_name", "group", "role", "permission"),
    "account_status": ("account_status", "status"),
    "privileged": ("privileged", "is_privileged"),
    "last_login": ("last_login", "last_logon", "last_activity"),
    "granted_date": ("granted_date", "assigned_date", "created"),
}

TERMINATED_STATES = {"terminated", "inactive", "disabled", "separated", "leaver"}
ACTIVE_ACCOUNT_STATES = {"active", "enabled", ""}
TRUE_VALUES = {"true", "yes", "y", "1", "privileged"}


class InputError(ValueError):
    """Raised when an input file is missing required columns or has invalid values."""


@dataclass
class Identity:
    identity_id: str
    username: str
    display_name: str
    email: str
    department: str
    manager: str
    employment_status: str
    termination_date: date | None
    identity_type: str

    @property
    def is_terminated(self) -> bool:
        return self.employment_status.strip().lower() in TERMINATED_STATES


@dataclass
class Entitlement:
    identity_id: str
    account_name: str
    application: str
    entitlement: str
    account_status: str
    privileged: bool
    last_login: date | None
    granted_date: date | None

    @property
    def account_active(self) -> bool:
        return self.account_status.strip().lower() in ACTIVE_ACCOUNT_STATES


@dataclass
class Dataset:
    identities: list[Identity] = field(default_factory=list)
    entitlements: list[Entitlement] = field(default_factory=list)

    def identity_index(self) -> dict[str, Identity]:
        return {i.identity_id: i for i in self.identities}


def parse_date(value: str | None, field_name: str = "date") -> date | None:
    if value is None:
        return None
    value = str(value).strip()
    if not value or value.lower() in {"null", "none", "never", "n/a"}:
        return None
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y/%m/%d", "%d-%b-%Y", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(value[:19] if "T" in value else value, fmt).date()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError as exc:
        raise InputError(f"invalid {field_name} value '{value}'") from exc


def _read_records(path: Path) -> list[dict]:
    if not path.is_file():
        raise InputError(f"file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as fh:
            return [dict(row) for row in csv.DictReader(fh)]
    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in ("records", "items", "data", "Resources"):
                if key in data:
                    data = data[key]
                    break
        if not isinstance(data, list):
            raise InputError(f"{path} must contain a JSON array of records")
        return [dict(r) for r in data]
    raise InputError(f"unsupported file type '{suffix}' for {path}; use .csv or .json")


def _pick(record: dict, aliases: tuple[str, ...]) -> str:
    lowered = {str(k).strip().lower().replace(" ", "_"): v for k, v in record.items()}
    for alias in aliases:
        if alias in lowered and lowered[alias] is not None:
            return str(lowered[alias]).strip()
    return ""


def _normalize(record: dict, mapping: dict[str, tuple[str, ...]]) -> dict[str, str]:
    return {key: _pick(record, aliases) for key, aliases in mapping.items()}


def load_identities(path: Path) -> list[Identity]:
    identities = []
    for n, record in enumerate(_read_records(path), start=2):
        row = _normalize(record, IDENTITY_COLUMNS)
        if not row["identity_id"]:
            raise InputError(f"{path}: record {n} has no identity_id")
        identities.append(Identity(
            identity_id=row["identity_id"],
            username=row["username"],
            display_name=row["display_name"] or row["username"],
            email=row["email"],
            department=row["department"],
            manager=row["manager"],
            employment_status=row["employment_status"] or "active",
            termination_date=parse_date(row["termination_date"], "termination_date"),
            identity_type=row["identity_type"] or "employee",
        ))
    return identities


def load_entitlements(path: Path) -> list[Entitlement]:
    entitlements = []
    for n, record in enumerate(_read_records(path), start=2):
        row = _normalize(record, ENTITLEMENT_COLUMNS)
        if not row["identity_id"] and not row["account_name"]:
            raise InputError(f"{path}: record {n} has neither identity_id nor account_name")
        if not row["entitlement"]:
            raise InputError(f"{path}: record {n} has no entitlement")
        entitlements.append(Entitlement(
            identity_id=row["identity_id"],
            account_name=row["account_name"],
            application=row["application"] or "unknown",
            entitlement=row["entitlement"],
            account_status=row["account_status"] or "active",
            privileged=row["privileged"].lower() in TRUE_VALUES,
            last_login=parse_date(row["last_login"], "last_login"),
            granted_date=parse_date(row["granted_date"], "granted_date"),
        ))
    return entitlements


def load_dataset(identities_path: Path, entitlements_path: Path) -> Dataset:
    return Dataset(load_identities(identities_path), load_entitlements(entitlements_path))
