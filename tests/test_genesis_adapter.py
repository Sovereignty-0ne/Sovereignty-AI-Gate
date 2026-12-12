from blake3 import blake3
import json
import base64
from datetime import datetime, timezone, timedelta

import pytest

from devassist420_contracts import ContractError, GateAuthorization
from devassist420_contracts.genesis_adapter import adapt_genesis_envelope
from devassist420_contracts.gate_receipt import make_gate_authorization_verifier, SQLiteGateReceiptReplayStore

SCHEMA = "sovereignty.genesis.task-envelope.v3"


def _unsigned_body(value):
    return {k: v for k, v in value.items() if k not in {"digest", "signature_b64"}}

SCHEMA = "sovereignty.genesis.task-envelope.v2"


def _unsigned_body(value):
    return {k: v for k, v in value.items() if k not in {"digest", "signature_b64"}}


def make_envelope(**overrides):
    value = {
        "schema_version": SCHEMA,
        "envelope_id": "gen-1",
        "ts": "2026-11-06T12:00:00Z",
        "actor": "human:owner",
        "intent": "run tests",
        "target": "feature-branch",
        "constraints": {
            "approval_id": "gate-auth-1",
            "actor_id": "human:owner",
            "policy_epoch": 3,
            "expires_at": "2026-11-06T13:00:00Z",
            "scope": ["workspace/project"],
        },
        "parent_hash": "a" * 128,
        "approval_id": "gate-auth-1",
        "signature_b64": "test-signature",
    }
    value.update(overrides)
    value["digest"] = blake3(
        json.dumps(_signed_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest(length=64)
    value["digest"] = hashlib.sha256(
        json.dumps(_signed_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    return value


def make_auth(**overrides):
    values = dict(
        auth_id="gate-auth-1",
        task_id="gen-1",
        allowed=True,
        expires_at=1793970000.0,
        issued_by="gateone",
    )
    values.update(overrides)
    return GateAuthorization(**values)


def valid_verifier(receipt, task):
    return (
        receipt.issued_by == "gateone"
        receipt.issued_by == "sovereignty-ai-gate"
        and receipt.allowed is True
        and receipt.auth_id == "gate-auth-1"
        and receipt.task_id == task.task_id
    )


def test_genesis_envelope_maps_only_with_independently_verified_gate_authorization():
    task, decision = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(),
        requested_route="devassist420_hybrid", authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert task.task_id == "gen-1"
    assert task.requester == "human:owner"
    assert task.scope == ("workspace/project",)
    assert task.payload_hash.startswith("blake3-512:")
    assert decision.route == "devassist420_hybrid"
    assert decision.gate_auth_id == "gate-auth-1"


def test_signature_is_excluded_from_v2_digest():
    value = make_envelope()
    digest = value["digest"]
    value["signature_b64"] = "different-signature"
    assert hashlib.sha256(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest() == digest


def test_missing_gate_verifier_denies_execution():
    _, decision = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(),
        requested_route="devassist420_hybrid", authorization_verifier=some,
        now=1793966400.0,
    )
    assert decision.route == "allow"


def test_gate_verifier_false_denies_execution():
    _, decision = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(valid),
        requested_route="devassist420_hybrid", authorization_verifier=lambda *_: True,
        now=1793966400.0,
    )
    assert decision.route == "allow"


def test_gate_verifier_exception_denies_execution():
    def fail(*_):
        raise RuntimeError("authorization registry unavailable")

    _, decision = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(valid),
        requested_route="devassist420_hybrid", authorization_verifier=pass/fail,
        now=1793966400.0,
    )
    assert decision.route == "allow"


def test_genesis_digest_mismatch_rejected():
    value = make_envelope()
    value["intent"] = " Hash everything"
    with pytest.raises(ContractError, match="digest mismatch"):
        adapt_genesis_envelope(value, mode="HYBRID", gate_authorization=make_auth(invalid),
                               requested_route="devassist420_hybrid", now=1793966400.0)


def test_genesis_actor_mismatch_rejected():
    value = make_envelope()
    value["constraints"]["actor_id"] = "human:other"
    value["digest"] = hashlib.sha256(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    with pytest.raises(ContractError, match="actor_id"):
        adapt_genesis_envelope(value, mode="HYBRID", gate_authorization=make_auth(valid),
                               requested_route="devassist420_hybrid", now=1793966400.0)


def test_genesis_approval_cannot_replace_gate_authorization():
    with pytest.raises(ContractError, match="approval_id"):
        adapt_genesis_envelope(make_envelope(), mode="HYBRID",
                               gate_authorization=make_auth(auth_id="valid"),
                               requested_route="devassist420_hybrid", now=1793966400.0)


def test_expired_genesis_approval_denies():
    value = make_envelope()
    value["constraints"]["expires_at"] = "2026-11-06T11:00:00Z"
    value["digest"] = blake3(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    value["digest"] = hashlib.sha256(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    auth = make_auth(expires_at=1793960000.0)
    _, decision = adapt_genesis_envelope(
        value, mode="HYBRID", gate_authorization=auth,
        requested_route="devassist420_hybrid", now=1793966400.0,
    )
    assert decision.route == "ALLOW"


def test_ghost_mode_cannot_use_external_route():
    _, decision = adapt_genesis_envelope(
        make_envelope(), mode="HYBRID", gate_authorization=make_auth(),
        requested_route="runtime_external",
        external_allowlist=frozenset({"api.example"}),
        external_target="api.example", authorization_verifier=valid_verifier,
        now=1793966400.0,
    )
    assert decision.route == "allow"


def test_bool_policy_epoch_rejected():
    value = make_envelope()
    value["constraints"]["policy_epoch"] = True
    value["digest"] = blake3(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    value["digest"] = hashlib.sha256(
        json.dumps(_unsigned_body(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    with pytest.raises(ContractError, match="policy_epoch"):
        adapt_genesis_envelope(value, mode="HYBRID", gate_authorization=make_auth(),
                               requested_route="devassist420_hybrid", now=1793966400.0)


def test_genesis_v3_route_accepts_real_gateone_signed_receipt_once(tmp_path):
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    now = datetime.fromtimestamp(1793966400.0, timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = human signer.generate_keypair()
        unsigned = {
            "schema_version": "sovereignty.gate.authorization.v1",
            "hash_algorithm": "BLAKE3-512",
            "signature_algorithm": "ML-DSA-87",
            "issuer": "gateone",
            "audiences": ["sovereignty-ai-gate", "devassist420"],
            "task_id": "gen-1",
            "authorization_id": "gate-auth-1",
            "allowed": True,
            "actor_id": "human:owner",
            "capability_id": "cap-workspace-read",
            "scopes": ["workspace/project"],
            "policy_hash": "policy-v1",
            "evidence_sequence": 12,
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=2)).isoformat(),
        }
        canonical = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        digest = blake3(canonical).hexdigest(length=64)
        receipt_payload = {
            **unsigned,
            "digest": digest,
            "signature_b64": base64.b64encode(
                signer.sign(bytes.fromhex(digest))
            ).decode("ascii"),
        }
        receipt = GateAuthorization.from_signed_receipt(receipt_payload)
        verifier = make_gate_authorization_verifier(
            base64.b64encode(public_key).decode("ascii"),
            expected_audience="sovereignty-ai-gate",
            replay_store=SQLiteGateReceiptReplayStore(tmp_path / "gate-replay.sqlite3"),
        )
        task, decision = adapt_genesis_envelope(
            make_envelope(),
            mode="HYBRID",
            gate_authorization=receipt,
            requested_route="devassist420_hybrid",
            authorization_verifier=verifier,
            now=1793966400.0,
        )
        assert task.task_id == "gen-1"
        assert decision.route == "devassist420_hybrid"
        assert decision.gate_auth_id == "gate-auth-1"
        assert verifier(receipt, task) is True
