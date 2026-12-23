"""Fail-closed liboqs provider for the Sovereignty PQC profile."""
from __future__ import annotations

from blake3 import blake3
import oqs

ML_DSA_87 = "ML-DSA-87"
ML_KEM_768 = "ML-KEM-768"
SLH_DSA_PARAMETER_SETS = frozenset({
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
})


class PQCProviderUnavailable(RuntimeError):
    """Raised when a required liboqs algorithm is not enabled."""


def _require_signature(algorithm: str) -> None:
    if algorithm not in oqs.get_enabled_sig_mechanisms():
        raise PQCProviderUnavailable(f"required signature algorithm unavailable: {algorithm}")


def _require_kem(algorithm: str) -> None:
    if algorithm not in oqs.get_enabled_kem_mechanisms():
        raise PQCProviderUnavailable(f"required KEM algorithm unavailable: {algorithm}")


def _require_bytes(value: bytes, name: str, *, allow_empty: bool = False) -> None:
    if not isinstance(value, bytes) or (not allow_empty and not value):
        raise ValueError(f"{name} must be bytes" if allow_empty else f"{name} must be non-empty bytes")


def _require_length(value: bytes, expected: int, name: str) -> None:
    if len(value) != expected:
        raise ValueError(f"{name} length mismatch: expected {expected}, got {len(value)}")


def blake3_512(data: bytes) -> bytes:
    _require_bytes(data, "data", allow_empty=True)
    return blake3(data).digest(length=64)


def generate_mldsa87_keypair() -> tuple[bytes, bytes]:
    _require_signature(ML_DSA_87)
    with oqs.Signature(ML_DSA_87) as signer:
        public = signer.generate_keypair()
        secret = signer.export_secret_key()
        _require_length(public, signer.details["length_public_key"], "ML-DSA-87 public key")
        _require_length(secret, signer.details["length_secret_key"], "ML-DSA-87 secret key")
    return bytes(public), bytes(secret)


def sign_mldsa87(message: bytes, secret_key: bytes) -> bytes:
    _require_bytes(message, "message", allow_empty=True)
    _require_bytes(secret_key, "secret_key")
    _require_signature(ML_DSA_87)
    with oqs.Signature(ML_DSA_87) as probe:
        _require_length(secret_key, probe.details["length_secret_key"], "ML-DSA-87 secret key")
    with oqs.Signature(ML_DSA_87, secret_key=secret_key) as signer:
        signature = signer.sign(message)
        _require_length(signature, signer.details["length_signature"], "ML-DSA-87 signature")
    return bytes(signature)


def verify_mldsa87(message: bytes, signature: bytes, public_key: bytes) -> bool:
    _require_bytes(message, "message", allow_empty=True)
    _require_bytes(signature, "signature")
    _require_bytes(public_key, "public_key")
    _require_signature(ML_DSA_87)
    with oqs.Signature(ML_DSA_87) as verifier:
        _require_length(public_key, verifier.details["length_public_key"], "ML-DSA-87 public key")
        _require_length(signature, verifier.details["length_signature"], "ML-DSA-87 signature")
        return bool(verifier.verify(message, signature, public_key))


def generate_mlkem768_keypair() -> tuple[bytes, bytes]:
    _require_kem(ML_KEM_768)
    with oqs.KeyEncapsulation(ML_KEM_768) as recipient:
        public = recipient.generate_keypair()
        secret = recipient.export_secret_key()
        _require_length(public, recipient.details["length_public_key"], "ML-KEM-768 public key")
        _require_length(secret, recipient.details["length_secret_key"], "ML-KEM-768 secret key")
    return bytes(public), bytes(secret)


def encapsulate_mlkem768(public_key: bytes) -> tuple[bytes, bytes]:
    _require_bytes(public_key, "public_key")
    _require_kem(ML_KEM_768)
    with oqs.KeyEncapsulation(ML_KEM_768) as sender:
        _require_length(public_key, sender.details["length_public_key"], "ML-KEM-768 public key")
        ciphertext, shared_secret = sender.encap_secret(public_key)
        _require_length(ciphertext, sender.details["length_ciphertext"], "ML-KEM-768 ciphertext")
    return bytes(ciphertext), bytes(shared_secret)


def decapsulate_mlkem768(ciphertext: bytes, secret_key: bytes) -> bytes:
    _require_bytes(ciphertext, "ciphertext")
    _require_bytes(secret_key, "secret_key")
    _require_kem(ML_KEM_768)
    with oqs.KeyEncapsulation(ML_KEM_768) as probe:
        _require_length(secret_key, probe.details["length_secret_key"], "ML-KEM-768 secret key")
        _require_length(ciphertext, probe.details["length_ciphertext"], "ML-KEM-768 ciphertext")
    with oqs.KeyEncapsulation(ML_KEM_768, secret_key=secret_key) as recipient:
        return bytes(recipient.decap_secret(ciphertext))


def _require_slh_algorithm(algorithm: str) -> None:
    if algorithm not in SLH_DSA_PARAMETER_SETS:
        raise ValueError("SLH-DSA parameter set must be an explicit FIPS 205 identifier")
    _require_signature(algorithm)


def generate_slh_dsa_keypair(algorithm: str) -> tuple[bytes, bytes]:
    _require_slh_algorithm(algorithm)
    with oqs.Signature(algorithm) as signer:
        public = signer.generate_keypair()
        secret = signer.export_secret_key()
        _require_length(public, signer.details["length_public_key"], f"{algorithm} public key")
        _require_length(secret, signer.details["length_secret_key"], f"{algorithm} secret key")
    return bytes(public), bytes(secret)


def sign_slh_dsa(algorithm: str, message: bytes, secret_key: bytes) -> bytes:
    _require_slh_algorithm(algorithm)
    _require_bytes(message, "message")
    _require_bytes(secret_key, "secret_key")
    with oqs.Signature(algorithm) as probe:
        _require_length(secret_key, probe.details["length_secret_key"], f"{algorithm} secret key")
    with oqs.Signature(algorithm, secret_key=secret_key) as signer:
        return bytes(signer.sign(message))


def verify_slh_dsa(algorithm: str, message: bytes, signature: bytes, public_key: bytes) -> bool:
    _require_slh_algorithm(algorithm)
    _require_bytes(message, "message")
    _require_bytes(signature, "signature")
    _require_bytes(public_key, "public_key")
    with oqs.Signature(algorithm) as verifier:
        _require_length(public_key, verifier.details["length_public_key"], f"{algorithm} public key")
        _require_length(signature, verifier.details["length_signature"], f"{algorithm} signature")
        return bool(verifier.verify(message, signature, public_key))
