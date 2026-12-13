"""Cryptographic verifier for GateOne ML-DSA-87 authorization receipts.

Genesis approval and route provenance are never treated as Gate authority.
Only a valid, task-bound, short-lived GateOne receipt can authorize execution.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import stat
from pathlib import Path
from datetime import datetime, timezone
from typing import Callable

from blake3 import blake3

from .contracts import GateAuthorization, TaskEnvelope

RECEIPT_SCHEMA = "sovereignty.gate.authorization.v2"
HASH_ALGORITHM = "BLAKE3-512"
SIGNATURE_ALGORITHM = "ML-DSA-87"


def verify_gate_authorization_receipt(
    receipt: GateAuthorization,
    task: TaskEnvelope,
    *,
    public_key_b64: str,
    expected_audience: str = "sovereignty-ai-gate",
    now: datetime | None = None,
    max_clock_skew_seconds: int = 30,
) -> bool:
    """Verify exact GateOne receipt bytes against a pinned ML-DSA-87 public key."""
    try:
        if not isinstance(receipt, GateAuthorization) or not isinstance(task, TaskEnvelope):
            return False
        if not receipt.signed_payload_json:
            return False
        payload = json.loads(receipt.signed_payload_json)
        required = {
            "schema_version", "hash_algorithm", "signature_algorithm", "issuer",
            "audiences", "task_id", "authorization_id", "allowed", "actor_id",
            "capability_id", "scopes", "policy_hash", "evidence_sequence",
            "issued_at", "expires_at", "task_digest", "digest", "signature_b64",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            return False
        if payload["schema_version"] != RECEIPT_SCHEMA:
            return False
        if payload["hash_algorithm"] != HASH_ALGORITHM or payload["signature_algorithm"] != SIGNATURE_ALGORITHM:
            return False
        if payload["issuer"] != "gateone" or payload["allowed"] is not True:
            return False
        if expected_audience not in payload["audiences"]:
            return False
        if payload["task_id"] != task.task_id or receipt.task_id != task.task_id:
            return False
        if payload["task_digest"] != task.payload_hash or receipt.task_digest != task.payload_hash:
            return False
        if payload["authorization_id"] != receipt.auth_id or receipt.issued_by != "gateone":
            return False
        if payload["actor_id"] != task.requester:
            return False
        scopes = payload["scopes"]
        if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) and s.strip() for s in scopes):
            return False
        if not set(scopes).issubset(set(task.scope)):
            return False
        if not isinstance(payload["capability_id"], str) or not payload["capability_id"].strip():
            return False
        if not isinstance(payload["policy_hash"], str) or not payload["policy_hash"].strip():
            return False
        if not isinstance(payload["digest"], str) or len(payload["digest"]) != 128:
            return False
        unsigned = {key: payload[key] for key in required if key not in {"digest", "signature_b64"}}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        calculated = blake3(canonical).hexdigest(length=64)
        if calculated != payload["digest"]:
            return False
        issued = datetime.fromisoformat(payload["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
        if issued.tzinfo is None or expires.tzinfo is None:
            return False
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            return False
        current = current.astimezone(timezone.utc)
        if issued.timestamp() > current.timestamp() + max_clock_skew_seconds:
            return False
        if (
            expires.timestamp() <= current.timestamp()
            or expires <= issued
            or (expires - issued).total_seconds() > 300
        ):
            return False
        if abs(receipt.expires_at - expires.timestamp()) > 0.001:
            return False
        signature = base64.b64decode(payload["signature_b64"], validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
        import oqs
        with oqs.Signature("ML-DSA-87") as verifier:
            return verifier.verify(bytes.fromhex(calculated), signature, public_key) is True
    except (ImportError, ValueError, TypeError, KeyError, OverflowError, json.JSONDecodeError):
        return False


class SQLiteGateReceiptReplayStore:
    """Durable one-use receipt ledger, scoped by authorization ID and audience."""

    def __init__(self, database: str | Path | None = None) -> None:
        configured = os.environ.get("SOVEREIGNTY_GATE_RECEIPT_DB", "")
        self.path = Path(database or configured or (Path.home() / ".sovereignty-ai-gate" / "gate-receipts.sqlite3")).expanduser()

    def consume_once(self, authorization_id: str, audience: str, digest: str) -> bool:
        try:
            if not self.path.is_absolute() or self.path == Path("/") or self.path.name in {"", ".", ".."}:
                return False
            if not self.path.parent.exists():
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(self.path.parent, 0o700)
            if stat.S_IMODE(self.path.parent.stat().st_mode) & 0o077:
                return False
            if self.path.is_symlink():
                return False
            if self.path.exists():
                os.chmod(self.path, 0o600)
            previous_umask = os.umask(0o077)
            try:
                db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("CREATE TABLE IF NOT EXISTS receipt_uses (authorization_id TEXT NOT NULL, audience TEXT NOT NULL, digest TEXT NOT NULL, consumed_at TEXT NOT NULL, PRIMARY KEY(authorization_id,audience))")
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "INSERT INTO receipt_uses(authorization_id,audience,digest,consumed_at) VALUES(?,?,?,?)",
                        (authorization_id, audience, digest, datetime.now(timezone.utc).isoformat()),
                    )
                except sqlite3.IntegrityError:
                    db.execute("ROLLBACK")
                    return False
                db.execute("COMMIT")
                os.chmod(self.path, 0o600)
                return True
            finally:
                try:
                    db.close()
                except (UnboundLocalError, sqlite3.Error):
                    pass
                finally:
                    os.umask(previous_umask)
        except (OSError, sqlite3.Error, ValueError):
            return False


def make_gate_authorization_verifier(
    public_key_b64: str,
    *,
    expected_audience: str = "sovereignty-ai-gate",
    replay_store: SQLiteGateReceiptReplayStore | None = None,
) -> Callable[[GateAuthorization, TaskEnvelope], bool]:
    """Create a strict cryptographic verifier with durable one-use replay protection."""
    if not isinstance(public_key_b64, str) or not public_key_b64.strip():
        raise ValueError("trusted GateOne ML-DSA-87 public key is required")
    store = replay_store or SQLiteGateReceiptReplayStore()

    def verify(receipt: GateAuthorization, task: TaskEnvelope) -> bool:
        if not verify_gate_authorization_receipt(
            receipt,
            task,
            public_key_b64=public_key_b64,
            expected_audience=expected_audience,
        ):
            return False
        try:
            payload = json.loads(receipt.signed_payload_json)
            return store.consume_once(
                receipt.auth_id,
                expected_audience,
                payload["digest"],
            )
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False

    return verify
