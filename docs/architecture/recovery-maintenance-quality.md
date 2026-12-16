# Recovery, Maintenance & Quality Control Plane

**Implementation status:** additive contract and validator; no recovery operation is executed by this package.

## Surfaces

- **PROJECT:** repository working tree, tracked files, workflow definitions, SCAR events and signatures.
- **LIBRARY:** component identity, pinned/observed digests, provenance, signed-delivery rehydration eligibility.
- **SESSION:** sealed checkpoint, hash-chain state, SCAR row state, open leases and resume eligibility.

## Runtime invariants

1. A schema-valid record is not proof of integrity, authenticity, authorization, or successful recovery.
2. A digest match establishes byte equality only. It does not authenticate provenance.
3. The required gate order is INVENTORY → INTEGRITY → SYNTAX_SCHEMA → UNIT_CONTRACT_TESTS → BEHAVIORAL → SCAR_APPEND → OWNER_ACCEPT.
4. A record marked PASS must contain all required gates, all with PASS status. Any missing, failed, blocked, unrun, unproven, or quarantined gate prohibits PASS.
5. Protected restore/quarantine/rehydration actions require an explicit, scoped owner acceptance record. This validator records eligibility; it does not execute the action.
6. Session resume requires both a verified hash chain and a matching verified SCAR row.
7. Library rehydration requires pinned and observed digests to match and provenance status PASS. Dependency replacement is never authorized by this record.
8. Identity, authorization, and provenance remain separate dimensions. A creator, an authorizing human, and a source/process must not be collapsed into one signer identity.
9. Provider credentials, human-owner keys, machine-owner keys, and coordinator identities remain distinct. No secrets belong in records.
10. Owner visibility and read-only diagnostics must remain available when a gate fails. A failed gate blocks the protected operation, not owner access to evidence.

## Cryptographic requirements

For environments requiring dual SCAR signatures, the verifier must perform actual ML-DSA-87 (FIPS 204) verification and companion Ed25519 verification against independently pinned trust material. Algorithm labels or signature-presence fields alone are insufficient. BLAKE3 must be computed by a real BLAKE3 implementation; a SHA-256 substitution is not conformant.

## Non-goals

This package does not perform repository rollback, deletion, overwrite, force-push, key rotation, deployment, provider promotion, cron activation, or device operations. Those require separate owner authorization and independently verified execution paths.

## Validation

Run the repository's existing test suite and the new recovery contract tests in CI. Until those runs complete, test status is NOT_RUN.
