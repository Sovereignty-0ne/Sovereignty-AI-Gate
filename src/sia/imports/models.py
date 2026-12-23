"""Canonical import models; legacy SHA3/Ed25519 bundles are not accepted."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sia.utils.hashing import HASH_ALGORITHM

IMPORT_SCHEMA_VERSION = "2.0"
SUPPORTED_VERSIONS = {IMPORT_SCHEMA_VERSION}


@dataclass(frozen=True)
class ImportedLedger:
    ledger_version: str
    ledger_hash: str
    records: tuple[dict[str, Any], ...]
    schema_version: str = IMPORT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ledger_version": self.ledger_version,
            "ledger_hash": self.ledger_hash,
            "records": list(self.records),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ImportedLedger":
        return cls(
            ledger_version=data["ledger_version"],
            ledger_hash=data["ledger_hash"],
            records=tuple(data["records"]),
            schema_version=data.get("schema_version", ""),
        )


@dataclass(frozen=True)
class ImportBundle:
    """Inbound bundle with explicit hash and signature algorithm identifiers."""

    bundle_id: str
    created_by: str
    payload: Any
    payload_hash: str
    signature: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    schema_version: str = IMPORT_SCHEMA_VERSION
    hash_algorithm: str = HASH_ALGORITHM
    signature_algorithm: str = "ML-DSA-87"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "payload": self.payload,
            "payload_hash": self.payload_hash,
            "signature": self.signature,
            "hash_algorithm": self.hash_algorithm,
            "signature_algorithm": self.signature_algorithm,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ImportBundle":
        return cls(
            bundle_id=data["bundle_id"],
            created_by=data["created_by"],
            payload=data["payload"],
            payload_hash=data["payload_hash"],
            signature=data["signature"],
            created_at=data.get("created_at", ""),
            schema_version=data.get("schema_version", ""),
            hash_algorithm=data.get("hash_algorithm", ""),
            signature_algorithm=data.get("signature_algorithm", ""),
        )
