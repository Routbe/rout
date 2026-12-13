# Merkle witness design: Signed Tree Heads for the audit hash chain

Status: **design only (2026-12-13 nightshift). No code, no migration,
no external anchoring yet.** Pinnacle pillar 2: periodic Signed Tree
Heads (STHs) of the audit hash chain and key rotations, anchored at
external public witnesses, so ROUT cannot silently rewrite its own
history — including ROUT itself, a compromised app role, or a
restored-and-edited database.

## What exists today (grounding)

- Hash-chained security audit log: v1 formula (db/0127), v2 formula
  (db/0308) covering every column, length-prefixed, null distinct
  from empty; `src/lib/audit-chain.ts` mirrors both formulas and
  `verifyChain` finds the first broken row.
- Daily checkpoints: `security_audit_checkpoints` (day, last_id,
  last_hash, row_count, signature), written by the audit-checkpoint
  cron; message `rout-audit-checkpoint:v1|day|lastId|lastHash|rowCount`.
- Asymmetric option already implemented: Ed25519 checkpoint signing/
  verification in `audit-chain.ts` (`signCheckpointEd25519`,
  `verifyCheckpointEd25519`) with signature_alg/public_key columns,
  so anyone holding the public key can verify and the server cannot
  forge a replacement after the fact without the key.

The gap: checkpoints live in the same database as the log. Whoever
can rewrite the log can rewrite the checkpoint row to match, unless
the signing key is out of reach **and** an old STH is held somewhere
ROUT does not control. That is the whole point of witnesses.

## Design

### Tree construction

- Leaves: one leaf per audit row, leaf hash =
  `SHA-256(0x00 || current_hash)` where `current_hash` is the v2
  chain hash (pre-0308 rows use their v1 hash; the leaf commits to
  the chain value, so formula history stays verifiable). RFC 6962
  domain separation: leaf prefix 0x00, node prefix 0x01.
- Tree: append-only Merkle tree over leaves in id order, built
  incrementally; root for tree size N is deterministic from the
  first N rows. Consistency proofs between size M and N (M < N)
  prove append-only growth; inclusion proofs prove a row is in the
  tree an STH commits to.
- Why both chain and tree: the chain proves order and row integrity
  locally; the tree gives compact, externally anchorable commitments
  and third-party-verifiable proofs without shipping the whole log.

### Signed Tree Head

STH = Ed25519 signature over a canonical, length-prefixed encoding
(same discipline as chain v2) of:

```
rout-audit-sth:v1 | tree_size | root_hash | last_id | last_hash |
row_count | timestamp (UTC, second precision) | key_id
```

- Cadence: hourly STH, daily anchoring (below); an STH is also cut
  on every key rotation, schema migration touching the audit tables,
  and before/after any restore drill or cutover.
- Signing key: non-exportable transit key in OpenBao
  (`rout-audit-sth`, signer policy = sign/verify only; see Phase 5
  OpenBao design), never in env, never in the database. Public key
  published at a well-known URL and in the repo; key_id binds the
  STH to a key generation, rotations are themselves STH-committed
  events signed by the old key (or, on compromise, by ceremony with
  witness notification).
- Key-rotation events for other roots (OIDC signing keys, audit
  HMAC secret, checkpoint key) are appended as distinguished audit
  rows, so they enter the tree like everything else; no side log.

### Witnesses and anchoring

- Witness = independent party that cosigns STHs after checking
  consistency with the last STH it saw (gossip/consistency model,
  as in Certificate Transparency and the Go checksum database).
  A witness never sees audit row contents, only STHs and proofs.
- Target set, in order of independence: (1) a public transparency
  log that accepts external checkpoints, (2) a second operator in a
  different jurisdiction/account running the witness verifier,
  (3) periodic publication of the daily STH in a place ROUT cannot
  retro-edit (signed git tag in the public repo + DNS TXT under
  DNSSEC). One witness is a start; the design goal is >= 2
  independent cosignatures before an STH is called anchored.
- Anchoring record kept locally: STH, witness cosignatures,
  consistency proof from previous anchored STH, timestamp. Stored
  append-only, shipped off-box with the audit archive; the local
  copy is evidence, the witnesses are the guarantee.

### Verification

- Anyone: fetch STH + public key, verify signature, request an
  inclusion proof for a row hash, check consistency between two
  STHs. A verifier CLI (pure, offline-capable) ships with the
  design's implementation phase; fixtures include forked-tree and
  truncated-log attacks that must be detected.
- ROUT itself: continuous verifier replays the chain, rebuilds the
  tree root, and alarms on any mismatch with the latest anchored
  STH; restore drills verify the restored log against the anchored
  STH before the drill is called green.
- Split-view defence: witnesses gossip STHs; two different signed
  STHs for the same tree_size are cryptographic proof of misbehaviour
  by the signer, publishable as-is.

## Threat model, honestly

- Detects: retroactive edit/deletion/reordering of audit rows,
  checkpoint forgery without the transit key, silent restore to an
  older state, split views shown to different verifiers.
- Does not prevent: rows never written (write-path integrity is the
  definer/RLS work, not this), signer-key compromise before
  detection (mitigated by non-exportable key + rotation STHs +
  witness consistency checks bounding the fork window), witness
  collusion (mitigated by independence/diversity, never eliminated).
- Privacy: STHs and proofs reveal tree size, timing and hashes only;
  leaf hashes commit to chain hashes, not row contents. Inclusion
  proofs are served for hashes the requester already has.

## Implementation phases (each its own PR, no migration before 0327
## is needed for phase 1)

1. Pure library: tree build, inclusion/consistency proofs, STH
   encode/sign/verify, fixtures incl. attack cases. No DB change.
2. STH cron: hourly STH from live chain head, stored append-only,
   signed via OpenBao transit once available (Ed25519 env key only
   as an explicitly temporary bridge with a removal date).
3. Witness client + first external anchor; verifier CLI published.
4. Continuous verification + alarm; restore-drill integration;
   key-rotation rows for OIDC/audit roots.
