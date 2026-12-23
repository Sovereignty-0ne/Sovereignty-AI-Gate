#!/usr/bin/env python3
"""Validate the local ML-DSA-87 OAuth credential bundle."""
from __future__ import annotations

import base64
import json
import stat
import sys
import tempfile
from pathlib import Path

from blake3 import blake3

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sia.crypto.pqc import sign_mldsa87, verify_mldsa87  # noqa: E402
from oauth_local_generator import (  # noqa: E402
    ALGORITHM, CLIENT_NAME, PRIVATE_KEY_NAME, PROVENANCE_NAME,
    _jwk_thumbprint, _json_bytes, decode_private_key_pem, generate,
)


def validate() -> None:
    with tempfile.TemporaryDirectory(prefix="sg-oauth-pqc-contract-") as temporary:
        output_dir = Path(temporary) / "credentials"
        client_path, private_path, provenance_path = generate("sovereignty-ai-studio", output_dir)
        assert {p.name for p in output_dir.iterdir()} == {CLIENT_NAME, PRIVATE_KEY_NAME, PROVENANCE_NAME}
        assert stat.S_IMODE(output_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(client_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(provenance_path.stat().st_mode) == 0o600

        client = json.loads(client_path.read_text(encoding="utf-8"))
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        assert "private_key" not in client
        assert client["service"] == "sovereignty-ai-studio"
        assert client["algorithm"] == ALGORITHM
        assert client["key_reference"] == PRIVATE_KEY_NAME

        jwk = client["public_key"]
        assert jwk["kty"] == "AKP"
        assert jwk["alg"] == ALGORITHM
        public_key = base64.urlsafe_b64decode(jwk["pub"] + "=" * (-len(jwk["pub"]) % 4))
        assert len(public_key) == 2592
        assert client["kid"] == _jwk_thumbprint(jwk)

        secret_key = decode_private_key_pem(private_path.read_bytes())
        assert len(secret_key) == 4896
        challenge = b"sovereignty-local-oauth-ml-dsa-87-key-match"
        signature = sign_mldsa87(challenge, secret_key)
        assert verify_mldsa87(challenge, signature, public_key)

        assert provenance["event"] == "credential_generated"
        assert provenance["algorithm"] == ALGORITHM
        assert provenance["kid"] == client["kid"]
        assert provenance["hash_algorithm"] == "BLAKE3-512"
        assert provenance["public_key_blake3_512"] == blake3(public_key).hexdigest(length=64)
        unsigned_provenance = dict(provenance)
        digest = unsigned_provenance.pop("provenance_digest_blake3_512")
        assert digest == blake3(_json_bytes(unsigned_provenance)).hexdigest(length=64)
        assert len(digest) == 128

        client_text = client_path.read_text(encoding="utf-8")
        provenance_text = provenance_path.read_text(encoding="utf-8")
        private_text = private_path.read_text(encoding="ascii")
        assert "ML-DSA-87 PRIVATE KEY" not in client_text + provenance_text
        assert private_text not in client_text + provenance_text


def main() -> int:
    try:
        validate()
    except (AssertionError, KeyError, OSError, TypeError, ValueError, RuntimeError) as exc:
        print(f"local-oauth-pqc-contract: FAIL ({type(exc).__name__})", file=sys.stderr)
        return 1
    print("Local OAuth ML-DSA-87 contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
