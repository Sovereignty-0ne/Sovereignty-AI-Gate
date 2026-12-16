"""Non-mutating recovery record validation and authority/gate invariants.

This module validates evidence records only. It does not restore, overwrite,
delete, rotate keys, append SCAR, or grant owner authority.
"""
from __future__ import annotations

from datetime import datetime
from importlib.resources import files
from typing import Any, Iterable

from jsonschema import Draft202012Validator, FormatChecker

GATE_ORDER = (
    "INVENTORY",
    "INTEGRITY",
    "SYNTAX_SCHEMA",
    "UNIT_CONTRACT_TESTS",
    "BEHAVIORAL",
    "SCAR_APPEND",
    "OWNER_ACCEPT",
)
PROTECTED_ACTIONS = {
    "QUARANTINE",
    "RESTORE_CHECKPOINT",
    "RESTORE_DELIVERY_PACKAGE",
    "REHYDRATE_SIGNED_DELIVERY",
}
PASS_STATUSES = {"PASS"}


class RecoveryContractError(ValueError):
    """A recovery record violates structural or runtime safety invariants."""


def _schema() -> dict[str, Any]:
    # Schema is kept in the repository as the canonical machine-readable contract.
    import json
    path = files("sia").joinpath("schemas/recovery-surfaces.schema.json")
    return json.loads(path.read_text(encoding="utf-8"))


def validate_record(record: dict[str, Any]) -> list[str]:
    """Return validation errors; never performs a recovery action."""
    validator = Draft202012Validator(_schema(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(record), key=lambda e: list(e.absolute_path))
    messages = [f"schema:{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors]
    if messages:
        return messages

    gates = record["gates"]
    names = [gate["name"] for gate in gates]
    if len(names) != len(set(names)):
        messages.append("gate sequence contains duplicate gate names")
    positions = [GATE_ORDER.index(name) for name in names]
    if positions != sorted(positions):
        messages.append("gate sequence is out of required order")

    if record["status"] == "PASS":
        missing = [name for name in GATE_ORDER if name not in names]
        if missing:
            messages.append("PASS requires every gate; missing: " + ", ".join(missing))
        if any(g["status"] != "PASS" for g in gates):
            messages.append("PASS is prohibited when any supplied gate is not PASS")
        if record.get("owner_accept", {}).get("required") and not record["owner_accept"].get("granted"):
            messages.append("PASS is prohibited without required scoped owner acceptance")

    owner_gate = next((g for g in gates if g["name"] == "OWNER_ACCEPT"), None)
    owner_accept = record.get("owner_accept", {})
    if owner_gate and owner_gate["status"] == "PASS":
        if owner_accept.get("required") is not True or owner_accept.get("granted") is not True:
            messages.append("OWNER_ACCEPT gate PASS requires granted scoped owner_accept evidence")
        if not owner_accept.get("scope") or not owner_accept.get("accepted_by") or not owner_accept.get("accepted_at"):
            messages.append("OWNER_ACCEPT gate PASS requires scope, accepted_by, and accepted_at")

    action = record.get("recovery_action", "NONE")
    owner = record.get("owner_accept", {})
    if action in PROTECTED_ACTIONS:
        if owner.get("required") is not True or owner.get("granted") is not True:
            messages.append("protected recovery action requires explicit scoped owner acceptance")
        if not owner.get("scope") or not owner.get("accepted_by") or not owner.get("accepted_at"):
            messages.append("protected recovery acceptance requires scope, accepted_by, and accepted_at")

    if record["surface"] == "LIBRARY":
        for component in record["components"]:
            if component.get("pinned_digest") != component.get("observed_digest"):
                messages.append(f"component {component['component_id']} digest mismatch or missing digest")
            if component["provenance_status"] != "PASS" and action == "REHYDRATE_SIGNED_DELIVERY":
                messages.append(f"component {component['component_id']} provenance is not PASS")

    if record["surface"] == "SESSION":
        if action == "RESUME_VERIFIED_STATE":
            if record["hash_chain_status"] != "PASS":
                messages.append("session resume requires a PASS hash chain")
            if record["scar_row_status"] != "PASS":
                messages.append("session resume requires a matching PASS SCAR row")
            if record["resume_status"] != "PASS":
                messages.append("session resume_status must be PASS")

    return messages


def require_valid_record(record: dict[str, Any]) -> None:
    errors = validate_record(record)
    if errors:
        raise RecoveryContractError("; ".join(errors))
