from copy import deepcopy

import pytest

from sia.recovery_contracts import validate_record


def base(surface="PROJECT"):
    record = {
        "schema_version": "1.0",
        "record_id": "rec-test-001",
        "surface": surface,
        "status": "NOT_RUN",
        "created_at": "2026-12-15T12:00:00Z",
        "gates": [],
    }
    if surface == "PROJECT":
        record.update({"scope": ["tracked_files"], "recovery_action": "NONE"})
    elif surface == "LIBRARY":
        record.update({
            "components": [{
                "component_id": "fixture-lib",
                "pinned_digest": {"algorithm": "BLAKE3", "value": "abc"},
                "observed_digest": {"algorithm": "BLAKE3", "value": "abc"},
                "provenance_status": "PASS",
            }],
            "recovery_action": "NONE",
            "replacement_authorized": False,
        })
    else:
        record.update({
            "session_id": "session-1",
            "hash_chain_status": "NOT_RUN",
            "scar_row_status": "NOT_RUN",
            "resume_status": "NOT_RUN",
            "recovery_action": "NONE",
        })
    return record


def test_valid_project_not_run_record_is_structurally_valid():
    assert validate_record(base()) == []


def test_pass_rejected_when_required_gates_are_missing():
    record = base()
    record["status"] = "PASS"
    assert any("PASS requires every gate" in e for e in validate_record(record))


def test_gate_order_is_enforced():
    record = base()
    record["gates"] = [
        {"name": "INTEGRITY", "status": "PASS"},
        {"name": "INVENTORY", "status": "PASS"},
    ]
    assert any("out of required order" in e for e in validate_record(record))


def test_protected_restore_requires_scoped_owner_acceptance():
    record = base()
    record["recovery_action"] = "RESTORE_CHECKPOINT"
    assert any("explicit scoped owner acceptance" in e for e in validate_record(record))


def test_library_digest_mismatch_is_rejected():
    record = base("LIBRARY")
    record["components"][0]["observed_digest"]["value"] = "different"
    assert any("digest mismatch" in e for e in validate_record(record))


def test_session_resume_requires_hash_chain_and_scar_row():
    record = base("SESSION")
    record.update({
        "hash_chain_status": "PASS",
        "scar_row_status": "NOT_RUN",
        "resume_status": "PASS",
        "recovery_action": "RESUME_VERIFIED_STATE",
    })
    assert any("matching PASS SCAR row" in e for e in validate_record(record))


def test_library_replacement_cannot_be_authorized_by_record():
    record = base("LIBRARY")
    record["replacement_authorized"] = True
    assert validate_record(record)
