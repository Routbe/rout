# rout-policy-v2 — ROUT-POLICY-V2

ROUT / Delplanche. Isolated Draft crate; production gen59 frozen, not
wired into any live stack.

Hybrid-signed account policy for a compromised web/DB/network tier:
canonical binary object, valid iff **Ed25519 AND ML-DSA-65** both verify
(fixed algorithm pair and fixed-size signature slots — downgrade to a
single signature or to V1 is unparseable). `#![forbid(unsafe_code)]`,
zero-allocation parser/decision logic (borrowed slices, fixed arrays).

Contents:

- `src/policy.rs` — wire format, monotone epoch anti-rollback store,
  hash-chain anchor, Native-Only Lock, BCC/PGP destination selection
  (DB-proposed values ignored), WebAuthn envelope binding check.
  Accept order is fail-fast: parse → hybrid verify → time → epoch/chain
  → checkpoint → anchor; state changes only on full success.
- `src/checkpoint.rs` — RFC 6962 leaf/node hashing, inclusion and
  consistency proof verification; C2SP tlog-checkpoint text parser
  (canonical shape only). Policy binds `(log_tree_size, checkpoint_root)`;
  shrinkage or same-size root change (equivocation) is rejected, growth
  requires a valid consistency proof against the previously bound root.
- `src/cose.rs` — WebAuthn/Passkey COSE_Key envelope parser: bounded
  CBOR subset, definite lengths, canonical shortest-form heads, no
  duplicate/unknown labels. Allowlist: EdDSA `-8`, ES256 `-7`,
  ML-DSA-65 `-49` (**experimental** COSE identifier, pinned in code;
  registration change must be a deliberate constant change). The signed
  policy binds `SHA-256(COSE_Key bytes)` + algorithm; a swapped passkey
  is rejected by `verify_webauthn_envelope`.
- `src/kani_harnesses.rs` — compositional Kani proofs (see REPORT.md).
  Only the two signature-verification primitives are abstracted by an
  oracle; they are KAT-tested in `tests/kat_checkpoint_cose.rs`.
- `tests/` — adversarial (exactly-one-valid-signature, silent BCC, PGP
  swap, rollback/fork, checkpoint shrink/equivocation/unproven growth,
  tamper sweep over every canonical byte, deterministic mutation fuzz),
  KATs (RFC 8032 Ed25519; deterministic ML-DSA-65 seed + context
  separation), RFC 6962 inclusion/consistency over real trees
  (sizes 1–16, all indices/pairs), C2SP and COSE rejection cases.
- `fuzz/` — cargo-fuzz target over the three parsers.

Dependencies (pinned): `ed25519-dalek =2.2.0`, `ml-dsa =0.1.3`
(RustCrypto, FIPS 204), `sha2 =0.10.9` with `force-soft` (software
SHA-256: no SHA-NI intrinsics in the verified surface; negligible cost
at policy sizes next to ML-DSA-65 verification). No home-grown crypto.

Formal model: `formal/rout-policy/` (Tamarin, with mutant shards).

Honest gaps: epoch-store/checkpoint persistence is the caller's job
(storage the web/DB tier cannot rewrite); signer key pinning/rotation
and witness cosignature cryptography are seams (`HybridKeys`,
checkpoint parser shape only); BCC validation is canonical-form, not
full RFC 5322.
