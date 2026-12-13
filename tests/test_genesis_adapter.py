import json
from datetime import datetime, timezone

import pytest
from blake3 import blake3

from devassist_contracts import ContractError, GateAuthorization
from devassist_contracts.genesis_adapter import adapt_genesis_envelope

SCHEMA = "sovereignty.genesis.task-envelope.v3"


def unsigned_body(value):
    return {key: item for key, item in value.items() if key not in {"digest", "signature_b64"}}


def make_envelope(**overrides):
    value = {
        "schema_version": SCHEMA,
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "envelope_id": "gen-1",
        "ts": "2026-11-06T12:00:00Z",
        "actor": "human:owner",
        "intent": "run tests",
        "target": "feature-branch",
        "constraints": {
            "approval_id": "gate-auth-1",
            "actor_id": "human:owner",
            "policy_epoch": 3,
            "expires_at": "2099-01-01T00:00:00Z",
            "scope": ["workspace/project"],
        },
        "parent_hash": "a" * 128,
        "approval_id": "gate-auth-1",
        "signature_b64": "owner-signature-placeholder",
    }
    value.update(overrides)
    value["digest"] = blake3(
        json.dumps(unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    return value


def make_auth(**overrides):
    values = {
        "auth_id": "gate-auth-1",
        "task_id": "gen-1",
        "allowed": True,
        "expires_at": 4070908700.0,
        "issued_by": "gateone",
        "task_digest": "blake3-512:" + make_envelope()["digest"],
    }
    values.update(overrides)
    return GateAuthorization(**values)


def valid_verifier(receipt, task):
    return (
        receipt.issued_by == "gateone"
        and receipt.allowed is True
        and receipt.auth_id == "gate-auth-1"
        and receipt.task_id == task.task_id
        and receipt.task_digest == task.payload_hash
    )


def test_v3_genesis_envelope_maps_only_with_independently_verified_gate_authorization():
    task, decision = adapt_genesis_envelope(
        make_envelope(),
        mode="HYBRID",
        gate_authorization=make_auth(),
        requested_route="runtime_local",
        authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert task.task_id == "gen-1"
    assert task.requester == "human:owner"
    assert task.scope == ("workspace/project",)
    assert task.payload_hash.startswith("blake3-512:")
    assert decision.route == "runtime_local"
    assert decision.gate_auth_id == "gate-auth-1"


def test_signature_is_excluded_from_unsigned_envelope_digest():
    value = make_envelope()
    digest = value["digest"]
    value["signature_b64"] = "different-owner-signature"
    recalculated = blake3(
        json.dumps(unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    assert recalculated == digest


def test_missing_gate_verifier_denies_execution():
    _, decision = adapt_genesis_envelope(
        make_envelope(),
        mode="HYBRID",
        gate_authorization=make_auth(),
        requested_route="runtime_local",
        authorization_verifier=None,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_gate_verifier_false_denies_execution():
    _, decision = adapt_genesis_envelope(
        make_envelope(),
        mode="HYBRID",
        gate_authorization=make_auth(),
        requested_route="runtime_local",
        authorization_verifier=lambda *_: False,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_gate_verifier_exception_denies_execution():
    def fail(*_):
        raise RuntimeError("authorization registry unavailable")

    _, decision = adapt_genesis_envelope(
        make_envelope(),
        mode="HYBRID",
        gate_authorization=make_auth(),
        requested_route="runtime_local",
        authorization_verifier=fail,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_genesis_digest_mismatch_is_rejected():
    value = make_envelope()
    value["intent"] = "tampered intent"
    with pytest.raises(ContractError, match="digest mismatch"):
        adapt_genesis_envelope(
            value, mode="HYBRID", gate_authorization=make_auth(),
            requested_route="runtime_local", now=1793966400.0,
        )


def test_genesis_actor_mismatch_is_rejected():
    value = make_envelope()
    value["constraints"]["actor_id"] = "human:other"
    value["digest"] = blake3(
        json.dumps(unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    with pytest.raises(ContractError, match="actor_id"):
        adapt_genesis_envelope(
            value, mode="HYBRID", gate_authorization=make_auth(),
            requested_route="runtime_local", authorization_verifier=valid_verifier,
            now=1793966400.0,
        )


def test_genesis_approval_id_cannot_replace_gate_authorization():
    with pytest.raises(ContractError, match="approval_id"):
        adapt_genesis_envelope(
            make_envelope(), mode="HYBRID",
            gate_authorization=make_auth(auth_id="different-auth"),
            requested_route="runtime_local", authorization_verifier=valid_verifier,
            now=1793966400.0,
        )


def test_expired_genesis_approval_denies():
    value = make_envelope()
    value["constraints"]["expires_at"] = "2026-11-06T11:00:00Z"
    value["digest"] = blake3(
        json.dumps(unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    _, decision = adapt_genesis_envelope(
        value, mode="HYBRID", gate_authorization=make_auth(
            task_digest="blake3-512:" + value["digest"],
            expires_at=1793960000.0,
        ),
        requested_route="runtime_local", authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_ghost_mode_cannot_use_external_route():
    _, decision = adapt_genesis_envelope(
        make_envelope(), mode="GHOST", gate_authorization=make_auth(),
        requested_route="runtime_external",
        external_allowlist=frozenset({"api.example"}),
        external_target="api.example",
        authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_hybrid_external_route_requires_owner_approval_and_allowlist():
    _, denied = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(),
        requested_route="runtime_external",
        external_allowlist=frozenset({"api.example"}),
        external_target="api.example",
        authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert denied.route == "escalate"

    _, allowed = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(),
        requested_route="runtime_external",
        external_allowlist=frozenset({"api.example"}),
        owner_approval_id="owner-approval-1",
        external_target="api.example",
        authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert allowed.route == "runtime_external"


def test_bool_policy_epoch_is_rejected():
    value = make_envelope()
    value["constraints"]["policy_epoch"] = True
    value["digest"] = blake3(
        json.dumps(unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    with pytest.raises(ContractError, match="policy_epoch"):
        adapt_genesis_envelope(
            value, mode="HYBRID", gate_authorization=make_auth(),
            requested_route="runtime_local", authorization_verifier=valid_verifier,
            now=1793966400.0,
        )
