"""Deterministic BLAKE3-512 hashing helpers for canonical SIA evidence."""
from __future__ import annotations

from typing import Any

from blake3 import blake3

from sia.utils.canonical import canonical_bytes

HASH_ALGORITHM = "BLAKE3-512"
DEFAULT_DOMAIN = "SIA_ARTIFACT"
BLAKE3_OUTPUT_BYTES = 64


def hash_bytes(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("hash input must be bytes")
    return blake3(data).digest(length=BLAKE3_OUTPUT_BYTES)


def hash_hex(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise TypeError("hash input must be bytes")
    return blake3(data).hexdigest(length=BLAKE3_OUTPUT_BYTES)


def canonical_hash(obj: Any, *, domain: str = DEFAULT_DOMAIN) -> str:
    if not isinstance(domain, str) or not domain:
        raise ValueError("hash domain must be a non-empty string")
    return hash_hex(domain.encode("utf-8") + b"\x00" + canonical_bytes(obj))


def hash_object(obj: Any) -> str:
    return canonical_hash(obj)


def chain_hash(previous_hash: str, entry: Any, *, domain: str = DEFAULT_DOMAIN) -> str:
    if not isinstance(previous_hash, str) or len(previous_hash) != 128:
        raise ValueError("previous_hash must be a 128-character BLAKE3-512 hex digest")
    try:
        bytes.fromhex(previous_hash)
    except ValueError as exc:
        raise ValueError("previous_hash must be hexadecimal") from exc
    return hash_hex(domain.encode("utf-8") + b"\x00" + previous_hash.encode("ascii") + b"\x00" + canonical_bytes(entry))
