# Genesis v3 → GateOne → Sovereignty-AI-Gate

## Envelope contract

- Schema: `sovereignty.genesis.task-envelope.v3`
- Hash: BLAKE3-512 over canonical unsigned JSON (64 bytes; 128 lowercase hex).
- Signature profile: ML-DSA-87 over the raw 64-byte digest.
- The algorithm identifiers `hash_algorithm` and `signature_algorithm` are mandatory signed fields.
- Parent hashes are BLAKE3-512 values.
- The signature and digest fields are excluded from the unsigned digest body to avoid circular signing.

## Authority separation

1. Genesis creates provenance and a proposed route. It does not authorize.
2. GateOne verifies the Genesis signature and trust bindings, then makes the independent authorization decision.
3. Sovereignty-AI-Gate validates the v3 envelope and maps it into its task contract. It still requires a separately verified GateOne `GateAuthorization` receipt before any executing route.
4. DevAssist420 coordinates and dispatches only after the Gate receipt is independently verified.
5. SCAR records provenance and outcomes; it does not grant authority.

Missing receipt, failed verifier, expired authorization, mismatched task ID, malformed envelope, or unsupported algorithm resolves to DENY.

## Current implementation boundary

The `devassist_contracts` bridge now validates the Genesis v3 BLAKE3-512 digest and explicit ML-DSA-87 profile. It does not verify the actor signature itself; that responsibility belongs to GateOne. Its route adapter now includes a BLAKE3-512 + ML-DSA-87 GateOne receipt verifier. It checks issuer, audience, task ID, actor, scope, expiry, policy binding, digest, and signature against a pinned GateOne public key. The public key remains an explicit deployment input; a caller-provided receipt object or Genesis approval field is not sufficient.

The package's general-purpose contract digest remains a separate internal digest domain. Genesis provenance is stored as `blake3-512:<128 hex>`; the bridge does not relabel a SHA-256 value as BLAKE3.

## Production status

The cryptographic verifier is exercised with an ephemeral ML-DSA-87 key in the dedicated PQC workflow. This proves receipt-format and verification interoperability, not production signing-key custody, a live GateOne receipt transport, or a running DevAssist adapter. Those remain blocked until owner-controlled signing-key custody and trusted public-key distribution are wired to the runtime and verified end-to-end.
