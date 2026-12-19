"""Master conformance suite for RFC-0000 through RFC-0024.

This suite exercises the currently implemented SIA authority surfaces.
The five model IDs below are synthetic, isolated conformance identities;
they are not a vendor/model catalog and must not be used for routing.
"""

from __future__ import annotations

import importlib

import pytest
from sia.crypto.pqc import generate_mldsa87_keypair, sign_mldsa87, verify_mldsa87

from sia import SovereignAuthority
from sia.delegation.models import DelegationToken
from sia.errors.exceptions import (
    ImportError as SIAImportError,
    PolicyDeniedError,
    RegistryDuplicateError,
)
from sia.export.models import ExportBundle
from sia.imports.models import ImportBundle
from sia.imports.validator import validate_import
from sia.memory.models import MemoryRecord
from sia.utils.hashing import hash_object


RFC_RANGE = tuple(f"RFC-{number:04d}" for number in range(25))

# Ten concrete SIA implementation surfaces, selected from the current src/sia tree.
SIA_SURFACES = (
    "sia.authority",
    "sia.authority_gate",
    "sia.security.boundary_registry",
    "sia.delegation.models",
    "sia.memory.models",
    "sia.export.models",
    "sia.imports.models",
    "sia.audit.ledger",
    "sia.conformance.harness",
    "sia.tools.models",
)

# Synthetic identities ensure five independent model slots without
# hard-coding or implying support for any commercial provider catalog.
MODELS = tuple(f"model:conformance-{number:02d}" for number in range(1, 6))

OWNER_ID = "user:conformance-owner"
MEMORY_SCOPE = ["memory.read", "memory.write"]


@pytest.fixture
def sa() -> SovereignAuthority:
    authority = SovereignAuthority(owner_id=OWNER_ID)
    authority.initialize()
    return authority


@pytest.fixture
def signing_key() -> tuple[bytes, bytes]:
    return generate_mldsa87_keypair()


def _signed_digest(signing_key: tuple[bytes, bytes], digest_hex: str) -> str:
    """Return a real ML-DSA-87 signature over the raw BLAKE3-512 digest."""
    return sign_mldsa87(bytes.fromhex(digest_hex), signing_key[1]).hex()


def _verify_digest(signing_key: tuple[bytes, bytes], signature_hex: str, digest_hex: str) -> bool:
    return verify_mldsa87(bytes.fromhex(digest_hex), bytes.fromhex(signature_hex), signing_key[0])


def test_rfc_index_is_contiguous() -> None:
    assert RFC_RANGE[0] == "RFC-0000"
    assert RFC_RANGE[-1] == "RFC-0024"
    assert len(RFC_RANGE) == 25
    assert len(set(RFC_RANGE)) == 25


def test_ten_sia_surfaces_import() -> None:
    assert len(SIA_SURFACES) == 10
    assert len(set(SIA_SURFACES)) == 10
    for module_name in SIA_SURFACES:
        importlib.import_module(module_name)


def test_five_model_slots_are_independent(sa: SovereignAuthority) -> None:
    assert len(MODELS) == 5
    assert len(set(MODELS)) == 5

    for index, model_id in enumerate(MODELS, start=1):
        boundary_id = f"boundary-model-{index:02d}"
        record_id = f"memory-model-{index:02d}"

        sa.register_boundary(
            boundary_id,
            model_id,
            "creator",
            scope=MEMORY_SCOPE,
        )
        record = MemoryRecord(
            record_id=record_id,
            model_id=model_id,
            content={"slot": index, "text": f"isolated-{index}"},
        )
        sa.store_memory(record)

        fetched = sa.read_memory(record_id, model_id)
        assert fetched.record_id == record_id
        assert fetched.model_id == model_id
        assert fetched.content == record.content

    active = sa.registry.list_active()
    assert len(active) == 5
    assert {record.model_id for record in active} == set(MODELS)


def test_all_ten_surfaces_register_boundaries(sa: SovereignAuthority) -> None:
    for index, surface in enumerate(SIA_SURFACES):
        model_id = MODELS[index % len(MODELS)]
        sa.register_boundary(
            f"boundary-surface-{index:02d}",
            model_id,
            "creator",
            scope=[f"surface:{surface}", "memory.read"],
        )

    records = sa.registry.list_active()
    assert len(records) == len(SIA_SURFACES)
    assert {record.boundary_id for record in records} == {
        f"boundary-surface-{index:02d}"
        for index in range(len(SIA_SURFACES))
    }


def test_duplicate_boundary_rejection_preserves_good_state(
    sa: SovereignAuthority,
) -> None:
    sa.register_boundary(
        "boundary-good",
        MODELS[0],
        "creator",
        scope=["memory.read"],
    )
    before_records = [
        (
            record.boundary_id,
            record.model_id,
            record.boundary_type,
            record.creator_id,
            tuple(record.scope),
            record.active,
        )
        for record in sa.registry.list_active()
    ]
    before_ledger_length = len(sa.ledger)

    with pytest.raises(RegistryDuplicateError):
        sa.register_boundary(
            "boundary-good",
            MODELS[1],
            "reader",
            scope=["memory.write"],
        )

    after_records = [
        (
            record.boundary_id,
            record.model_id,
            record.boundary_type,
            record.creator_id,
            tuple(record.scope),
            record.active,
        )
        for record in sa.registry.list_active()
    ]
    assert after_records == before_records
    assert len(sa.ledger) == before_ledger_length
    sa.verify_ledger()


def test_pipeline_delegation_is_recorded(sa: SovereignAuthority) -> None:
    token = DelegationToken(
        token_id="delegation-conformance-001",
        grantor_id=OWNER_ID,
        grantee_id=MODELS[3],
        scope=["memory.read"],
    )
    issued = sa.issue_delegation(token)

    assert issued.token_id == token.token_id
    assert issued.grantee_id == MODELS[3]
    assert issued.scope == ["memory.read"]
    assert sa.ledger.all_entries()[-1].event_type == "delegation.issued"


def test_export_hash_and_signature_are_real(
    sa: SovereignAuthority,
    signing_key: tuple[bytes, bytes],
) -> None:
    payload = {
        "version": "0.1.0",
        "rfc_range": list(RFC_RANGE),
        "model_slots": list(MODELS),
    }
    payload_hash = hash_object(payload)
    signature = _signed_digest(signing_key, payload_hash)

    bundle = sa.create_export(
        "export-conformance-001",
        payload,
        payload_hash,
        signature,
    )

    assert isinstance(bundle, ExportBundle)
    assert bundle.bundle_id == "export-conformance-001"
    assert bundle.payload_hash == hash_object(bundle.payload)
    assert _verify_digest(signing_key, bundle.signature, bundle.payload_hash)


def test_import_hash_and_signature_are_verified_before_load(
    sa: SovereignAuthority,
    signing_key: tuple[bytes, bytes],
) -> None:
    payload = {
        "ledger_version": "1.0",
        "ledger_hash": "a" * 128,
        "records": [{"event": "conformance.import"}],
    }
    payload_hash = hash_object(payload)
    signature = _signed_digest(signing_key, payload_hash)
    bundle = ImportBundle(
        bundle_id="import-conformance-001",
        created_by="user:external-conformance",
        payload=payload,
        payload_hash=payload_hash,
        signature=signature,
        created_at="2026-12-18T00:00:00+00:00",
    )

    validate_import(bundle)
    assert _verify_digest(signing_key, bundle.signature, bundle.payload_hash)
    sa.load_import(bundle)


def test_import_rejects_payload_hash_mismatch(
    sa: SovereignAuthority,
    signing_key: tuple[bytes, bytes],
) -> None:
    payload = {
        "ledger_version": "1.0",
        "ledger_hash": "b" * 128,
        "records": [],
    }
    bundle = ImportBundle(
        bundle_id="import-conformance-bad-hash",
        created_by="user:external-conformance",
        payload=payload,
        payload_hash="0" * 128,
        signature=_signed_digest(signing_key, "0" * 128),
        created_at="2026-12-18T00:00:00+00:00",
    )

    with pytest.raises(SIAImportError) as exc_info:
        validate_import(bundle)

    assert exc_info.value.code == "E4000"
    assert sa.ledger.all_entries()[-1].event_type == "authority.init"


def test_ledger_grows_once_per_boundary_event(sa: SovereignAuthority) -> None:
    initial = len(sa.ledger)
    sa.register_boundary(
        "boundary-ledger-growth",
        MODELS[1],
        "reader",
        scope=["memory.read"],
    )
    assert len(sa.ledger) == initial + 1
    assert sa.ledger.all_entries()[-1].event_type == "boundary.registered"


def test_pipeline_ledger_verifies(sa: SovereignAuthority) -> None:
    sa.register_boundary(
        "boundary-ledger-verify",
        MODELS[2],
        "delegate",
        scope=[],
    )
    sa.verify_ledger()


def test_policy_denies_by_default(sa: SovereignAuthority) -> None:
    with pytest.raises(PolicyDeniedError):
        sa.enforce_policy(
            {"action": "unlisted.action", "model_id": "model:unlisted"}
        )


def test_memory_consent_is_model_scoped(sa: SovereignAuthority) -> None:
    record = MemoryRecord(
        record_id="memory-consent-owner",
        model_id=MODELS[0],
        content={"classification": "owner-scoped"},
        consent=[MODELS[1]],
    )
    sa.store_memory(record)

    assert sa.read_memory(record.record_id, MODELS[0]).record_id == record.record_id
    assert sa.read_memory(record.record_id, MODELS[1]).record_id == record.record_id

    from sia.errors.exceptions import MemoryConsentDeniedError

    with pytest.raises(MemoryConsentDeniedError):
        sa.read_memory(record.record_id, MODELS[2])


def test_end_to_end_authority_pipeline(
    sa: SovereignAuthority,
    signing_key: tuple[bytes, bytes],
) -> None:
    """Exercise init → boundary → delegation → memory → export → import → verify."""
    model_id = MODELS[4]
    sa.register_boundary(
        "boundary-e2e",
        model_id,
        "creator",
        scope=MEMORY_SCOPE,
    )
    sa.issue_delegation(
        DelegationToken(
            token_id="delegation-e2e",
            grantor_id=OWNER_ID,
            grantee_id=model_id,
            scope=["memory.read"],
        )
    )
    sa.store_memory(
        MemoryRecord(
            record_id="memory-e2e",
            model_id=model_id,
            content={"text": "pipeline"},
        )
    )
    assert sa.read_memory("memory-e2e", model_id).content == {"text": "pipeline"}

    payload = {
        "ledger_version": "1.0",
        "ledger_hash": hash_object({"source": "e2e"}),
        "records": [{"event": "e2e"}],
    }
    payload_hash = hash_object(payload)
    signature = _signed_digest(signing_key, payload_hash)
    imported = ImportBundle(
        bundle_id="import-e2e",
        created_by="user:e2e-source",
        payload=payload,
        payload_hash=payload_hash,
        signature=signature,
        created_at="2026-12-18T00:00:00+00:00",
    )
    validate_import(imported)
    assert _verify_digest(signing_key, imported.signature, imported.payload_hash)
    sa.load_import(imported)
    sa.verify_ledger()

    event_types = [entry.event_type for entry in sa.ledger.all_entries()]
    assert "authority.init" in event_types
    assert "boundary.registered" in event_types
    assert "delegation.issued" in event_types
    assert "memory.access" in event_types
    assert "import.loaded" in event_types


def test_mldsa87_signature_rejects_tampering(signing_key: tuple[bytes, bytes]) -> None:
    digest = hash_object({"purpose": "tamper-test"})
    signature = _signed_digest(signing_key, digest)
    assert _verify_digest(signing_key, signature, digest)
    assert not _verify_digest(signing_key, signature, hash_object({"purpose": "tampered"}))
