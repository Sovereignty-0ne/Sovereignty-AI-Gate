"""Strict bridge from Genesis v3 envelopes into Sovereignty-AI-Gate contracts.

The bridge maps provenance and intent. It cannot mint GateAuthorization.
Executing routes require a Gate-issued authorization independently verified
by an injected trusted-registry verifier. Missing or failed verification denies.
"""
from __future__ import annotations

from blake3 import blake3
import json
from datetime import datetime
from typing import Any, Callable, Mapping, Optional

from .contracts import GateAuthorization, RouteDecision, TaskEnvelope, decide_route

GENESIS_SCHEMA_VERSION = "sovereignty.genesis.task-envelope.v3"
GENESIS_HASH_ALGORITHM = "BLAKE3-512"
GENESIS_SIGNATURE_ALGORITHM = "ML-DSA-87"
_REQUIRED = frozenset({
    "schema_version", "hash_algorithm", "signature_algorithm", "envelope_id", "ts", "actor", "intent", "target",
    "constraints", "parent_hash", "approval_id", "signature_b64", "digest",
})
_REQUIRED_CONSTRAINTS = frozenset({
    "approval_id", "actor_id", "policy_epoch", "expires_at", "scope",
})


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def adapt_genesis_envelope(
    source: Mapping[str, Any],
    *,
    mode: str = "GHOST",
) -> TaskEnvelope:
    """Translate and validate a signed Genesis v3 envelope; grant no authority."""
    if not isinstance(source, Mapping) or set(source) != _REQUIRED:
        raise ValueError("Genesis v3 envelope fields do not match the strict contract")
    if source.get("schema_version") != GENESIS_SCHEMA_VERSION:
        raise ValueError("unsupported Genesis schema version")
    if source.get("hash_algorithm") != GENESIS_HASH_ALGORITHM:
        raise ValueError("unsupported Genesis hash algorithm")
    if source.get("signature_algorithm") != GENESIS_SIGNATURE_ALGORITHM:
        raise ValueError("unsupported Genesis signature algorithm")
    constraints = source["constraints"]
    if not isinstance(constraints, dict) or _REQUIRED_CONSTRAINTS - set(constraints):
        raise ValueError("Genesis constraints are incomplete")
    if set(constraints) - (_REQUIRED_CONSTRAINTS | {"notes"}):
        raise ValueError("Genesis constraints contain unknown fields")
    scope = constraints["scope"]
    if not isinstance(scope, list) or not scope or not all(isinstance(x, str) and x for x in scope):
        raise ValueError("Genesis scope must be a non-empty string list")
    if constraints["actor_id"] != source["actor"]:
        raise ValueError("Genesis actor binding mismatch")
    parent_hash = source["parent_hash"]
    if not isinstance(parent_hash, str) or len(parent_hash) != 128:
        raise ValueError("Genesis parent_hash must be a 128-character BLAKE3-512 digest")
    try:
        bytes.fromhex(parent_hash)
    except ValueError as exc:
        raise ValueError("Genesis parent_hash must be hexadecimal") from exc
    if constraints["approval_id"] != source["approval_id"]:
        raise ValueError("Genesis approval binding mismatch")
    epoch = constraints["policy_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError("Genesis policy_epoch is invalid")
    if not isinstance(source["signature_b64"], str) or not source["signature_b64"].strip():
        raise ValueError("Genesis signature is required")

    body = {key: source[key] for key in _REQUIRED if key not in {"digest", "signature_b64"}}
    expected = blake3(_canonical(body)).hexdigest(length=64)
    if not isinstance(source["digest"], str) or source["digest"] != expected:
        raise ValueError("Genesis envelope digest mismatch")

    return TaskEnvelope(
        task_id=source["envelope_id"],
        requester=source["actor"],
        intent=source["intent"],
        scope=tuple(scope),
        mode=mode,
        created_at=source["ts"],
        payload_hash="blake3-512:" + expected,
    )


def decide_genesis_handoff(
    envelope: TaskEnvelope,
    *,
    gate_authorization: GateAuthorization | None,
    requested_route: str = "runtime_local",
    authorization_verifier: Callable[[GateAuthorization, TaskEnvelope], bool] | None = None,
    external_allowlist: frozenset[str] = frozenset(),
    owner_approval_id: Optional[str] = None,
    external_target: Optional[str] = None,
    decision_id: str = "",
    now: Optional[float] = None,
) -> RouteDecision:
    """Only an independently verified Gate proof can enable an executing route.

    The verifier must consult a trusted Gate-issued receipt/registry and bind
    issuer, authorization ID, task ID, expiry, and request identity. Literal
    True is required; missing verifier, exception, or any other value denies.
    """
    verified_authorization = None
    if gate_authorization is not None and authorization_verifier is not None:
        try:
            if authorization_verifier(gate_authorization, envelope) is True:
                verified_authorization = gate_authorization
        except Exception:
            verified_authorization = None
    return decide_route(
        envelope=envelope,
        auth=verified_authorization,
        requested_route=requested_route,
        external_allowlist=external_allowlist,
        owner_approval_id=owner_approval_id,
        external_target=external_target,
        decision_id=decision_id,
        now=now,
    )
