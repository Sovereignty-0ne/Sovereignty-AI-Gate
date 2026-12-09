"""Strict bridge from Genesis envelopes into Sovereignty-AI-Gate contracts.

The bridge maps provenance and intent. It cannot mint GateAuthorization.
Executing routes require a Gate-issued authorization that is independently
verified by an injected verifier. Missing, failed, or exceptional verification
always resolves to DENY.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping, Optional

from .contracts import GateAuthorization, RouteDecision, TaskEnvelope, decide_route


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def adapt_genesis_envelope(
    source: Mapping[str, Any],
    *,
    mode: str = "GHOST",
) -> TaskEnvelope:
    """Translate the canonical Genesis envelope into a non-authorizing task."""
    required = {
        "envelope_id", "ts", "actor", "intent", "target",
        "constraints", "parent_hash", "digest",
    }
    if not isinstance(source, Mapping) or required - set(source):
        raise ValueError("incomplete Genesis envelope")
    constraints = source["constraints"]
    if not isinstance(constraints, dict):
        raise ValueError("Genesis constraints must be an object")
    scope = constraints.get("scope")
    if not isinstance(scope, list) or not scope or not all(isinstance(x, str) and x for x in scope):
        raise ValueError("Genesis scope must be a non-empty string list")

    body = {key: source[key] for key in (
        "envelope_id", "ts", "actor", "intent", "target", "constraints", "parent_hash"
    )}
    body["approval_id"] = source.get("approval_id")
    body["signature_b64"] = source.get("signature_b64")
    expected = hashlib.sha256(_canonical(body)).hexdigest()
    if not isinstance(source["digest"], str) or source["digest"] != expected:
        raise ValueError("Genesis envelope digest mismatch")

    return TaskEnvelope(
        task_id=source["envelope_id"],
        requester=source["actor"],
        intent=source["intent"],
        scope=tuple(scope),
        mode=mode,
        created_at=source["ts"],
        payload_hash="sha256:" + expected,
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
    """Authorize a handoff only after independent verification of Gate proof.

    GateAuthorization is a data contract, not a cryptographic signature.
    The injected verifier must consult a trusted Gate-issued receipt or
    authorization registry and bind issuer, task, expiry, and request identity.
    The verifier must return literal True. Missing verifier, exceptions, and
    all other values are DENY.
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
