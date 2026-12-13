import json

from blake3 import blake3

from devassist_contracts.contracts import GateAuthorization
from devassist_contracts.genesis_bridge import adapt_genesis_envelope, decide_genesis_handoff

SCHEMA = "sovereignty.genesis.task-envelope.v3"


def genesis_dict(**overrides):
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
        "parent_hash": "0" * 128,
        "approval_id": "auth-1",
        "signature_b64": "owner-signature-placeholder",
    }
    body.update(overrides)
    unsigned = {key: value for key, value in body.items() if key not in {"digest", "signature_b64"}}
    body["digest"] = blake3(
        json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest(length=64)
    return body


def gate_auth(**overrides):
    values = {
        "auth_id": "auth-1",
        "task_id": "task-01",
        "allowed": True,
        "expires_at": 4070908700.0,
        "issued_by": "gateone",
        "task_digest": "blake3-512:" + genesis_dict()["digest"],
    }
    values.update(overrides)
    return GateAuthorization(**values)


def test_genesis_v3_envelope_maps_with_bounded_provenance():
    mapped = adapt_genesis_envelope(genesis_dict(), mode="GHOST")
    assert mapped.task_id == "task-01"
    assert mapped.scope == ("read",)
    assert mapped.payload_hash.startswith("blake3-512:")


def test_digest_tampering_is_rejected():
    data = genesis_dict()
    data["intent"] = "tampered"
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
    token = gate_auth(task_id="different-task")
    decision = decide_genesis_handoff(mapped, gate_authorization=token)
    assert decision.route == "deny"


def test_task_bound_gate_authorization_allows_local_route_only_with_verifier():
    mapped = adapt_genesis_envelope(genesis_dict())
    token = gate_auth()
    decision = decide_genesis_handoff(
        mapped,
        gate_authorization=token,
        requested_route="runtime_local",
        authorization_verifier=lambda receipt, task: (
            receipt.issued_by == "gateone"
            and receipt.auth_id == "auth-1"
            and receipt.task_id == task.task_id
            and receipt.allowed is True
            and receipt.task_digest == task.payload_hash
        ),
        now=1793966400.0,
    )
    assert decision.route == "runtime_local"


def test_gate_receipt_without_crypto_verifier_is_denied():
    mapped = adapt_genesis_envelope(genesis_dict())
    decision = decide_genesis_handoff(mapped, gate_authorization=gate_auth())
    assert decision.route == "deny"


def test_gate_receipt_verifier_failure_is_denied():
    mapped = adapt_genesis_envelope(genesis_dict())
    decision = decide_genesis_handoff(
        mapped,
        gate_authorization=gate_auth(),
        authorization_verifier=lambda _receipt, _task: False,
        now=1793966400.0,
    )
    assert decision.route == "deny"


def test_genesis_external_route_requires_owner_approval():
    mapped = adapt_genesis_envelope(genesis_dict(), mode="HYBRID")
    token = gate_auth()
    verifier = lambda receipt, task: (
        receipt.task_id == task.task_id
        and receipt.allowed is True
        and receipt.task_digest == task.payload_hash
    )
    denied = decide_genesis_handoff(
        mapped,
        gate_authorization=token,
        requested_route="runtime_external",
        authorization_verifier=verifier,
        external_allowlist=frozenset({"api.example"}),
        external_target="api.example",
        now=1793966400.0,
    )
    assert denied.route == "escalate"

    allowed = decide_genesis_handoff(
        mapped,
        gate_authorization=token,
        requested_route="runtime_external",
        authorization_verifier=verifier,
        external_allowlist=frozenset({"api.example"}),
        owner_approval_id="owner-approval-1",
        external_target="api.example",
        now=1793966400.0,
    )
    assert allowed.route == "runtime_external"
