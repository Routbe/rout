# Transparency log engine (C2SP tlog-tiles)

Status: **pure engine only — not wired to any route, database, key, or
deployment.** Nothing in this document is live. Production key custody,
persistence, witness selection, and serving are separate decisions that
require their own approval.

## What this is

`src/lib/transparency/tlog.ts` is a sans-I/O implementation of the static
tiled transparency log formats, so ROUT's public anchors can later be
published in a form that independent monitors and witnesses can verify
without trusting rout.be:

| Spec | Version | Used for |
| --- | --- | --- |
| [tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0) | v1.0.0 | Tile/entry-bundle layout: height-8 tiles, 256 hashes per full tile, `.p/<W>` partial tiles, `xNNN` index path encoding |
| [tlog-checkpoint](https://c2sp.org/tlog-checkpoint@v1.1.0) | v1.1.0 | Checkpoint body: origin, tree size, base64 root hash |
| [signed-note](https://c2sp.org/signed-note@v1.1.0) | v1.1.0 | Signed notes, Ed25519 log signatures (type `0x01`), key IDs, verifier keys (vkeys) |
| [tlog-cosignature](https://c2sp.org/tlog-cosignature@v1.1.0) | v1.1.0 | Timestamped Ed25519 witness cosignatures (type `0x04`, `cosignature/v1`) |
| [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0) | v1.1.0 | `add-checkpoint` semantics (200/400/403/404/409/422) as a pure state machine |

Merkle hashing is RFC 6962 §2.1 SHA-256 (leaf `H(0x00‖entry)`, node
`H(0x01‖left‖right)`, empty root `H("")`). Inclusion/consistency proof
generation follows RFC 6962 §2.1.1/§2.1.2; verification follows the
RFC 9162 §2.1.3.2/§2.1.4.2 algorithms. Ed25519 verification is strict
RFC 8032 (not ZIP-215).

## Public anchors only (no user data)

There is deliberately **no raw-entry append API**. The log accepts exactly
five allowlisted entry types, each with a fixed field set and no free-text
field, so user data cannot be encoded even by a buggy or compromised
caller:

- `release-digest` — version, `sha256:` digest, 40-hex commit
- `jwks-key-rotation` — kid, algorithm (`EdDSA`/`ES256`/`ES384` only),
  key thumbprint digest
- `dane-key-rotation` — name in the `rout.be` zone only, digest
- `ech-key-rotation` — name in the `rout.be` zone only, config digest
- `schema-chain-hash` — schema version, chain hash, previous chain hash

Unknown types, extra/missing fields, non-canonical encodings, and
malformed values are rejected before hashing (fail-closed).

## Anti-split-view

- **Clients** (`CheckpointVerifier`) keep a trusted checkpoint that only
  moves forward through a verified consistency proof. Rollback, a
  same-size different root, or an inconsistent larger checkpoint is
  rejected without mutating state. The first checkpoint requires an
  explicit trust-on-first-use flag.
- **Witnesses** (`Witness`) remember the latest cosigned checkpoint and
  only cosign checkpoints consistent with it, returning the tlog-witness
  status codes. State moves before the cosignature is produced; a real
  deployment must persist that move atomically before responding.
- **Quorum**: checkpoint verification requires at least 1 distinct witness
  cosignature (distinct public keys; the same key under two names counts
  once and is rejected in policy), with optional freshness window.
  A quorum of 0 is a policy error, never a silent downgrade.

## Known gaps (explicit, not hidden)

- ML-DSA-44 cosignatures (type `0x06`) and the ROUT hybrid profile
  (Ed25519 log signature + ML-DSA-65 cosignature quorum, `0xff` +
  identifier) are implemented in `src/lib/transparency/tlog-pq.ts`
  (docs/security/PQ-HYBRID.md). The Ed25519-only `verifyCheckpoint`
  remains the explicit legacy path; the hybrid verifier rejects
  Ed25519-only checkpoints as a downgrade.
- No persistence, HTTP serving (`<prefix>/checkpoint`, `/tile/...`), log
  key, or witness enrolment exists yet. `TransparencyLog.staticResources()`
  produces the exact static resource map a future serving layer would
  publish, but nothing publishes it.
- The in-memory engine recomputes roots from leaf hashes (O(n) per root).
  That is fine for a low-volume anchor log and for verification; a
  persisted tile store is the scaling step if volume ever grows.
- Tree sizes are capped at `Number.MAX_SAFE_INTEGER`.

## Tests

`src/lib/transparency/tlog.test.ts` covers: the signed-note specification
example vector, known SHA-256/RFC 6962 digests, exhaustive inclusion and
consistency proofs for all sizes ≤ 64 (with tamper/truncation negatives),
forked-history (split-view) proofs, the tlog-tiles 70,000-leaf resource
example from the spec, tile/bundle root reconstruction at boundary sizes
(1/255/256/257/511/512/700), allowlist rejection of user-data-shaped
entries, checkpoint tampering, quorum/freshness/replay negatives, the
anti-split-view client state machine, and the witness `add-checkpoint`
status-code matrix. Test keys are derived from public strings in the test
file and are marked TEST ONLY; no production key material exists here.
