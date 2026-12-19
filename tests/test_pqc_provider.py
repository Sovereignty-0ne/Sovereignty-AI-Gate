from __future__ import annotations

import pytest
import oqs
from blake3 import blake3

from sia.utils.canonical import canonical_bytes
from sia.utils.hashing import hash_object

from sia.crypto.pqc import (
    blake3_512, decapsulate_mlkem768, encapsulate_mlkem768,
    generate_mldsa87_keypair, generate_mlkem768_keypair,
    generate_slh_dsa_keypair, sign_mldsa87, sign_slh_dsa,
    verify_mldsa87, verify_slh_dsa, SLH_DSA_PARAMETER_SETS,
)


def test_blake3_512_known_prefix_and_output_size():
    digest = blake3_512(b"")
    assert digest.hex().startswith("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    assert len(digest) == 64


def test_mldsa87_sign_verify_and_tamper_rejection():
    public_key, secret_key = generate_mldsa87_keypair()
    message = b"Sovereignty ML-DSA-87 provider conformance"
    signature = sign_mldsa87(message, secret_key)
    assert verify_mldsa87(message, signature, public_key)
    assert not verify_mldsa87(message + b"!", signature, public_key)
    assert len(public_key) == 2592
    assert len(secret_key) == 4896
    assert len(signature) == 4627


def test_mldsa87_rejects_short_public_key():
    with pytest.raises(ValueError):
        verify_mldsa87(b"message", b"\x00", b"\x00" * 32)


def test_mlkem768_encapsulation_decapsulation():
    public_key, secret_key = generate_mlkem768_keypair()
    ciphertext, sender_secret = encapsulate_mlkem768(public_key)
    recipient_secret = decapsulate_mlkem768(ciphertext, secret_key)
    assert sender_secret == recipient_secret
    assert len(sender_secret) == 32


def test_mlkem768_rejects_short_public_key():
    with pytest.raises(ValueError):
        encapsulate_mlkem768(b"\x00")


def test_slh_dsa_requires_explicit_fips205_parameter_set():
    with pytest.raises(ValueError):
        generate_slh_dsa_keypair("SLH-DSA")


def test_slh_dsa_fips205_enabled_parameter_set_sign_verify_and_tamper_rejection():
    available = sorted(SLH_DSA_PARAMETER_SETS.intersection(oqs.get_enabled_sig_mechanisms()))
    assert available, "liboqs runtime exposes no enabled FIPS 205 SLH-DSA parameter set"
    algorithm = available[0]
    public_key, secret_key = generate_slh_dsa_keypair(algorithm)
    message = b"Sovereignty SLH-DSA FIPS 205 conformance"
    signature = sign_slh_dsa(algorithm, message, secret_key)
    assert verify_slh_dsa(algorithm, message, signature, public_key)
    assert not verify_slh_dsa(algorithm, message + b"!", signature, public_key)


def test_mldsa87_accepts_empty_message_without_fallback():
    public_key, secret_key = generate_mldsa87_keypair()
    signature = sign_mldsa87(b"", secret_key)
    assert verify_mldsa87(b"", signature, public_key)


def test_sia_object_hash_is_domain_separated_blake3_512():
    value = {"unicode": "café", "sequence": [1, 2, 3]}
    expected = blake3(b"SIA_ARTIFACT\\x00" + canonical_bytes(value)).hexdigest(length=64)
    assert hash_object(value) == expected
    assert len(hash_object(value)) == 128
