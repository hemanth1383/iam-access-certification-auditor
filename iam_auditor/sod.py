"""Separation of Duties matrix loading."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .models import InputError

VALID_SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass(frozen=True)
class SodRule:
    rule_id: str
    name: str
    side_a: tuple[str, ...]
    side_b: tuple[str, ...]
    severity: str
    description: str = ""


def _entitlement_list(value, rule_id: str, side: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value:
        raise InputError(f"SoD rule {rule_id}: '{side}' must list at least one entitlement")
    return tuple(str(v).strip().lower() for v in value)


def load_sod_matrix(path: Path) -> list[SodRule]:
    if not path.is_file():
        raise InputError(f"SoD matrix not found: {path}")
    data = yaml.safe_load(path.read_text()) or {}
    rules_raw = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(rules_raw, list):
        raise InputError("SoD matrix must contain a 'rules' list")

    rules: list[SodRule] = []
    seen = set()
    for n, raw in enumerate(rules_raw, start=1):
        if not isinstance(raw, dict):
            raise InputError(f"SoD rule #{n} must be a mapping")
        rule_id = str(raw.get("id", f"SOD-{n:03d}"))
        if rule_id in seen:
            raise InputError(f"duplicate SoD rule id '{rule_id}'")
        seen.add(rule_id)
        severity = str(raw.get("severity", "high")).lower()
        if severity not in VALID_SEVERITIES:
            raise InputError(f"SoD rule {rule_id}: invalid severity '{severity}'")

        if "conflicting_entitlements" in raw:
            pair = raw["conflicting_entitlements"]
            if not isinstance(pair, list) or len(pair) != 2:
                raise InputError(f"SoD rule {rule_id}: 'conflicting_entitlements' must contain exactly two entries")
            side_a = _entitlement_list(pair[0], rule_id, "conflicting_entitlements[0]")
            side_b = _entitlement_list(pair[1], rule_id, "conflicting_entitlements[1]")
        else:
            side_a = _entitlement_list(raw.get("side_a"), rule_id, "side_a")
            side_b = _entitlement_list(raw.get("side_b"), rule_id, "side_b")

        rules.append(SodRule(
            rule_id=rule_id,
            name=str(raw.get("name", rule_id)),
            side_a=side_a,
            side_b=side_b,
            severity=severity,
            description=str(raw.get("description", "")),
        ))
    return rules
