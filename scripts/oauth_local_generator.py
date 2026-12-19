#!/usr/bin/env python3
"""Generate a local ML-DSA-87 OAuth client credential bundle.

The public JWK follows RFC 9964 (AKP). The expanded liboqs private key
is stored only in a mode-0600 local PEM envelope; it is never returned
in the public descriptor, logged, or written to the repository.
No network calls are performed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from blake3 import blake3

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sia.crypto.pqc import generate_mldsa87_keypair  # noqa: E402

PRIVATE_KEY_NAME = "oauth-private-key.pem"
CLIENT_NAME = "oauth-client.json"
PROVENANCE_NAME = "provenance.json"
ALGORITHM = "ML-DSA-87"
SERVICE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
PEM_BEGIN = "-----BEGIN ML-DSA-87 PRIVATE KEY-----"
PEM_END = "-----END ML-DSA-87 PRIVATE KEY-----"


def _write_new_file(path: Path, content: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, mode)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _json_bytes(document: dict[str, object]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwk_thumbprint(jwk: dict[str, str]) -> str:
    # RFC 9964 AKP thumbprints use the RFC 7638 JWK thumbprint procedure.
    required = {"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]}
    canonical = json.dumps(required, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _b64url(hashlib.sha256(canonical).digest())


def _encode_private_key_pem(secret_key: bytes) -> bytes:
    encoded = base64.b64encode(secret_key).decode("ascii")
    body = "\n".join(textwrap.wrap(encoded, 64))
    return f"{PEM_BEGIN}\n{body}\n{PEM_END}\n".encode("ascii")


def decode_private_key_pem(data: bytes) -> bytes:
    try:
        lines = data.decode("ascii").strip().splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("private key PEM must be ASCII") from exc
    if len(lines) < 3 or lines[0] != PEM_BEGIN or lines[-1] != PEM_END:
        raise ValueError("private key PEM label is invalid")
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise ValueError("private key PEM payload is invalid") from exc


def generate(service: str, output_dir: Path) -> tuple[Path, Path, Path]:
    if not SERVICE_PATTERN.fullmatch(service):
        raise ValueError("service must be 1-128 lowercase ASCII letters, digits, '.', '_' or '-'")
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("output directory must be a real directory, not a symlink")
    os.chmod(output_dir, stat.S_IRWXU)

    private_path = output_dir / PRIVATE_KEY_NAME
    client_path = output_dir / CLIENT_NAME
    provenance_path = output_dir / PROVENANCE_NAME

    public_bytes, secret_bytes = generate_mldsa87_keypair()
    public_jwk = {"kty": "AKP", "alg": ALGORITHM, "pub": _b64url(public_bytes)}
    kid = _jwk_thumbprint(public_jwk)
    client_document = {
        "client_id": service,
        "service": service,
        "algorithm": ALGORITHM,
        "kid": kid,
        "key_reference": PRIVATE_KEY_NAME,
        "public_key": public_jwk,
    }
    provenance_document = {
        "schema_version": "2.0",
        "event": "credential_generated",
        "service": service,
        "algorithm": ALGORITHM,
        "kid": kid,
        "jwk_thumbprint_algorithm": "RFC7638-SHA-256",
        "hash_algorithm": "BLAKE3-512",
        "public_key_blake3_512": blake3(public_bytes).hexdigest(length=64),
        "artifacts": {"client": CLIENT_NAME, "private_key": PRIVATE_KEY_NAME},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "scripts/oauth_local_generator.py",
    }
    provenance_document["provenance_digest_blake3_512"] = blake3(
        _json_bytes(provenance_document)
    ).hexdigest(length=64)

    created: list[Path] = []
    try:
        _write_new_file(private_path, _encode_private_key_pem(secret_bytes), 0o600)
        created.append(private_path)
        _write_new_file(client_path, _json_bytes(client_document), 0o600)
        created.append(client_path)
        _write_new_file(provenance_path, _json_bytes(provenance_document), 0o600)
        created.append(provenance_path)
    except Exception:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        raise

    directory_fd = os.open(output_dir, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return client_path, private_path, provenance_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        client_path, private_path, provenance_path = generate(args.service, args.output_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"oauth-local-generator: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"Generated ML-DSA-87 OAuth client descriptor: {client_path}")
    print(f"Generated private key (mode 0600): {private_path}")
    print(f"Generated BLAKE3-512 provenance record: {provenance_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
