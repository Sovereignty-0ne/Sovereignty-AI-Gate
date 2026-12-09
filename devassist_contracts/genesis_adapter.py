"""Strict Genesis v3 adapter for the Sovereignty-AI-Gate contract.

This module translates a signed Genesis v3 envelope and validates its
structure/digest. GateOne performs the Genesis actor signature verification.
Executing routes still require an independently verified GateAuthorization.
"""
from __future__ import annotations

from blake3 import blake3
import json
from datetime import datetime
from typing import Callable, Mapping, Optional

from .common import ContractError, digest
from .contracts import GateAuthorization, RouteDecision, TaskEnvelope
from .genesis_bridge import GENESIS_SCHEMA_VERSION, decide_genesis_handoff

_REQUIRED = frozenset({
    "schema_version", "hash_algorithm", "signature_algorithm", "envelope_id", "ts", "actor", "intent", "target",
    "constraints", "parent_hash", "approval_id", "signature_b64", "digest",
})
_ALLOWED_CONSTRAINTS = frozenset({
    "approval_id", "actor_id", "policy_epoch", "expires_at", "scope", "notes"
})
_REQUIRED_CONSTRAINTS = frozenset({
    "approval_id", "actor_id", "policy_epoch", "expires_at", "scope"
})


def _genesis_digest(envelope: Mapping[str, object]) -> str:
    body = {
        key: envelope[key]
        for key in _REQUIRED
        if key not in {"digest", "signature_b64"}
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return blake3(canonical.encode("utf-8")).hexdigest(length=64)


def adapt_genesis_envelope(
    envelope: Mapping[str, object],
    *,
    mode: str,
    gate_authorization: GateAuthorization,
    requested_route: str,
    authorization_verifier: Callable[[GateAuthorization, TaskEnvelope], bool] | None = None,
    external_allowlist: frozenset[str] = frozenset(),
    owner_approval_id: Optional[str] = None,
    external_target: Optional[str] = None,
    decision_id: str = "",
    now: Optional[float] = None,
) -> tuple[TaskEnvelope, RouteDecision]:
    """Validate v2 provenance and require independent Gate proof for execution."""
    if not isinstance(envelope, Mapping):
        raise ContractError("Genesis envelope must be a mapping")
    missing = _REQUIRED - set(envelope)
    if missing:
        raise ContractError(f"Genesis v3 envelope missing fields: {sorted(missing)}")
    if set(envelope) != _REQUIRED:
        raise ContractError("Genesis v3 envelope fields do not match the strict contract")
    if envelope["schema_version"] != GENESIS_SCHEMA_VERSION:
        raise ContractError("unsupported Genesis schema version")
    if envelope["hash_algorithm"] != "BLAKE3-512":
        raise ContractError("unsupported Genesis hash algorithm")
    if envelope["signature_algorithm"] != "ML-DSA-87":
        raise ContractError("unsupported Genesis signature algorithm")
    for field in ("envelope_id", "ts", "actor", "intent", "target", "parent_hash", "approval_id", "signature_b64"):
        value = envelope[field]
        if not isinstance(value, str) or not value.strip():
            raise ContractError(f"{field} must be a non-empty string")

    parent_hash = envelope["parent_hash"]
    if len(parent_hash) != 128 or any(c not in "0123456789abcdef" for c in parent_hash.lower()):
        raise ContractError("parent_hash must be a 128-character BLAKE3-512 hex digest")

    constraints = envelope["constraints"]
    if not isinstance(constraints, dict):
        raise ContractError("constraints must be a mapping")
    unknown = set(constraints) - _ALLOWED_CONSTRAINTS
    missing_constraints = _REQUIRED_CONSTRAINTS - set(constraints)
    if unknown:
        raise ContractError(f"unknown Genesis constraints: {sorted(unknown)}")
    if missing_constraints:
        raise ContractError(f"missing Genesis constraints: {sorted(missing_constraints)}")

    approval_id = constraints["approval_id"]
    actor_id = constraints["actor_id"]
    epoch = constraints["policy_epoch"]
    expires_at = constraints["expires_at"]
    scope = constraints["scope"]
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise ContractError("approval_id must be non-empty")
    if not isinstance(actor_id, str) or actor_id != envelope["actor"]:
        raise ContractError("actor_id must match Genesis actor")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ContractError("policy_epoch must be a non-negative integer")
    if not isinstance(scope, list) or not scope or any(not isinstance(x, str) or not x.strip() for x in scope):
        raise ContractError("scope must be a non-empty list of strings")
    if not isinstance(expires_at, str) or not expires_at.strip():
        raise ContractError("expires_at must be a non-empty ISO-8601 timestamp")

    try:
        parsed_expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if parsed_expiry.tzinfo is None or parsed_expiry.utcoffset() is None:
            raise ValueError("timezone required")
        genesis_expiry = parsed_expiry.timestamp()
    except (ValueError, OverflowError) as exc:
        raise ContractError("expires_at must be timezone-aware ISO-8601") from exc

    if envelope["approval_id"] != approval_id:
        raise ContractError("top-level approval_id does not match Genesis constraints")
    if not isinstance(gate_authorization, GateAuthorization):
        raise ContractError("a Gate-issued GateAuthorization is required")
    if gate_authorization.task_id != envelope["envelope_id"]:
        raise ContractError("Gate authorization task_id does not match Genesis envelope_id")
    if gate_authorization.auth_id != approval_id:
        raise ContractError("Genesis approval_id does not match Gate authorization")
    if gate_authorization.expires_at > genesis_expiry:
        raise ContractError("Gate authorization must not outlive Genesis approval expiry")

    supplied_digest = envelope["digest"]
    if not isinstance(supplied_digest, str) or supplied_digest != _genesis_digest(envelope):
        raise ContractError("Genesis v3 envelope digest mismatch")

    task = TaskEnvelope(
        task_id=envelope["envelope_id"],
        requester=envelope["actor"],
        intent=envelope["intent"],
        scope=tuple(scope),
        mode=mode,
        created_at=envelope["ts"],
        payload_hash="blake3-512:" + supplied_digest,
    )

    current = datetime.now().timestamp() if now is None else now
    if current >= genesis_expiry:
        decision = RouteDecision(
            decision_id or f"rd-{task.task_id}",
            task.task_id,
            "deny",
            task.mode,
            "Genesis approval expired",
        )
    else:
        decision = decide_genesis_handoff(
            task,
            gate_authorization=gate_authorization,
            requested_route=requested_route,
            authorization_verifier=authorization_verifier,
            external_allowlist=external_allowlist,
            owner_approval_id=owner_approval_id,
            external_target=external_target,
            decision_id=decision_id,
            now=current,
        )
    return task, decision
