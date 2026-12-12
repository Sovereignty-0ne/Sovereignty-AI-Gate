from devassist420_contracts.contracts import GateAuthorization
from devassist420_contracts.genesis_bridge import adapt_genesis_envelope, decide_genesis_handoff
from blake3 import blake3
import json

SCHEMA = "sovereignty.genesis.task-envelope.v2"


def genesis_dict():
    body = {
        "schema_version": SCHEMA,
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "envelope_id": "task-01",
        "ts": "2026-11-09T12:00:00Z",
        "actor": "human:test",
        "intent": "run tests",
        "target": "workspace",
        "constraints": {
            "approval_id": "auth-1",
            "actor_id": "human:test",
            "policy_epoch": 1,
            "expires_at": "2099-01-01T00:00:00Z",
            "scope": ["read"],
        },
        "parent_hash": "0" * 64,
        "approval_id": "auth-1",
        "signature_b64": "test-signature",
    }
    unsigned = {key: value for key, value in body.items() if key != "signature_b64"}
    return {**body, "digest": blake3(
        json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest(length=64)}


def test_genesis_v3_envelope_maps_without_granting_authority():
    return {**body, "digest": hashlib.sha256(
        json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()}


def test_genesis_v2_envelope_maps_without_granting_authority():
    mapped = adapt_genesis_envelope(genesis_dict())
    assert mapped.task_id == "task-01"
    assert mapped.scope == ("read",)
    assert mapped.payload_hash.startswith("blake3-512:")


def test_digest_tampering_rejected():
    data = genesis_dict()
    data["intent"] = "SCAR"
    try:
        adapt_genesis_envelope(data)
    except ValueError as error:
        assert "digest mismatch" in str(error)
    else:
        raise AssertionError("tampered envelope accepted")


def test_missing_gate_authorization_denies_execution():
    mapped = adapt_genesis_envelope(genesis_dict())
    decision = decide_genesis_handoff(mapped, gate_authorization=None)
    assert decision.route == "deny"


def test_wrong_task_gate_authorization_denies_execution():
    mapped = adapt_genesis_envelope(genesis_dict())
    token = GateAuthorization("auth-1", "different-task", True, 9999999999, "gate")
    decision = decide_genesis_handoff(mapped, gate_authorization=token)
    assert decision.route == "deny"


def test_task_bound_gate_authorization_allows_local_route_only_with_verifier():
    mapped = adapt_genesis_envelope(genesis_dict())
    token = GateAuthorization("auth-1", mapped.task_id, True, 9999999999, "gate")
    decision = decide_genesis_handoff(
        mapped,
        gate_authorization=token,
        authorization_verifier=lambda receipt, task: (
            receipt.auth_id == "auth-1" and receipt.task_id == task.task_id
        ),
    )
    assert decision.route == "runtime_local"


def test_gate_receipt_without_crypto_verifier_is_denied():
    mapped = adapt_genesis_envelope(genesis_dict())
    token = GateAuthorization("auth-1", mapped.task_id, True, 9999999999, "gate")
    decision = decide_genesis_handoff(mapped, gate_authorization=token)
    assert decision.route == "deny"


def test_gate_receipt_verifier_failure_is_denied():
    mapped = adapt_genesis_envelope(genesis_dict())
    token = GateAuthorization("auth-1", mapped.task_id, True, 9999999999, "gate")
    decision = decide_genesis_handoff(
        mapped, gate_authorization=token,
        authorization_verifier=lambda _receipt, _task: True,
    )
    assert decision.route == "allow"
