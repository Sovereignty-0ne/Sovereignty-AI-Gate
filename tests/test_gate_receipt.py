from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from blake3 import blake3

from devassist_contracts.contracts import GateAuthorization, TaskEnvelope
from devassist_contracts.gate_receipt import verify_gate_authorization_receipt


def _signed_receipt(sign, now):
    unsigned = {
        "schema_version": "sovereignty.gate.authorization.v2",
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "issuer": "gateone",
        "audiences": ["sovereignty-ai-gate", "devassist420"],
        "task_id": "task-1",
        "authorization_id": "auth-1",
        "allowed": True,
        "actor_id": "human:owner",
        "capability_id": "cap-read",
        "scopes": ["workspace/project"],
        "policy_hash": "policy-v1",
        "evidence_sequence": 12,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=2)).isoformat(),
        "task_digest": "blake3-512:" + ("a" * 128),
    }
    canonical = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest = blake3(canonical).hexdigest(length=64)
    signature = base64.b64encode(sign(bytes.fromhex(digest))).decode("ascii")
    return {**unsigned, "digest": digest, "signature_b64": signature}


def _task():
    return TaskEnvelope(
        task_id="task-1",
        requester="human:owner",
        intent="run tests",
        scope=("workspace/project",),
        mode="GHOST",
        created_at="2026-12-09T12:00:00Z",
        payload_hash="blake3-512:" + ("a" * 128),
    )


def test_gateone_signed_receipt_verifies_and_binds_task_scope_and_audience():
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        payload = _signed_receipt(signer.sign, now)
        receipt = GateAuthorization.from_signed_receipt(payload)
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        assert verify_gate_authorization_receipt(
            receipt, _task(), public_key_b64=public_key_b64,
            expected_audience="sovereignty-ai-gate", now=now,
        ) is True
        assert verify_gate_authorization_receipt(
            receipt, _task(), public_key_b64=public_key_b64,
            expected_audience="wrong-audience", now=now,
        ) is False
        assert verify_gate_authorization_receipt(
            receipt, _task(), public_key_b64=public_key_b64,
            expected_audience="devassist420", now=now + timedelta(minutes=3),
        ) is False
        tampered = dict(payload)
        tampered["scopes"] = ["workspace/delete"]
        tampered_receipt = GateAuthorization.from_signed_receipt(tampered)
        assert verify_gate_authorization_receipt(
            tampered_receipt, _task(), public_key_b64=public_key_b64,
            expected_audience="sovereignty-ai-gate", now=now,
        ) is False


def test_unsigned_gate_authorization_object_is_not_a_signed_receipt():
    receipt = GateAuthorization("auth-1", "task-1", True, 9999999999, "gateone")
    assert verify_gate_authorization_receipt(
        receipt, _task(), public_key_b64="AA==",
        expected_audience="sovereignty-ai-gate",
    ) is False


def test_gate_authorization_verifier_consumes_signed_receipt_once(tmp_path):
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    from devassist_contracts.gate_receipt import (
        SQLiteGateReceiptReplayStore,
        make_gate_authorization_verifier,
    )

    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        payload = _signed_receipt(signer.sign, now)
        receipt = GateAuthorization.from_signed_receipt(payload)
        verifier = make_gate_authorization_verifier(
            base64.b64encode(public_key).decode("ascii"),
            expected_audience="sovereignty-ai-gate",
            replay_store=SQLiteGateReceiptReplayStore(tmp_path / "replay.sqlite3"),
        )
        assert verifier(receipt, _task()) is True
        assert verifier(receipt, _task()) is False
