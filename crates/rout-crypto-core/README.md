# rout-crypto-core

Pure validation core for ROUT token/session/DPoP/FAPI policy, as
compile-time type-state machines. `no_std` (+ `alloc`),
`#![forbid(unsafe_code)]`, exact-pinned dependencies (`zeroize`,
`subtle`), pinned toolchain 1.95.0 — same conventions as the wasm
crates and `tools/rout-verify`.

## What it is

- **Token** (`token`): `AccessToken<Unverified>` → `Verified` only via
  signature verification (`SignatureVerifier` trait, caller-supplied)
  plus the claim policy mirrored from `src/lib/oauth/token-policy.ts`
  (`validAccessClaims`, `parseOidcPrompt`, `parseMaxAge`).
- **DPoP** (`dpop`): `Unverified` → `SignatureVerified` → `Consumed`.
  Claim binding (htm/htu/iat window 60 s/5 s/ath constant-time,
  mirroring `src/lib/protocol/dpop.ts`) and jti consumption
  (`ReplayCache` trait; db/0295 in production) happen in one move;
  a consumed proof has no usable API and proofs are not `Clone`.
- **FAPI** (`fapi`): mirror of `src/lib/oauth/fapi-profile.ts`
  (db/0328) — downgrade carriers, registration shape, DPoP-bound
  tokens, grant restrictions.
- **Session** (`session`): `Active` → `Revoked`/`Expired`, terminal
  states authorize nothing; idle timeout and absolute cap both bind
  on every use.
- **PKCE/redirect** (`pkce`): RFC 7636 shape, constant-time challenge
  comparison, byte-for-byte redirect URI match.
- **Secrets** (`secret`): zeroize-on-drop, redacted `Debug`, no `Clone`.
- **Backup diode** (`backup`, feature-gated, off by default): Exit D
  chunked backup sealing — per-object DEK wrapped by OpenBao Transit
  and by a 2-of-3 Shamir-split DR root key, AES-256-GCM-SIV /
  XChaCha20-Poly1305 chunks, BLAKE3 Merkle DAG, Ed25519+ML-DSA-65
  hybrid-signed manifests, put-only writer traits. Design and honest
  activation gaps: `docs/security/BACKUP-DIODE.md`. The default build
  (validation core, wasm, Kani, fuzz) does not compile this module or
  its dependencies.

## Verification

- Unit tests mirror the TS policy vectors
  (`src/lib/oauth/crypto-core-vectors.test.ts` asserts the same
  inputs/outcomes on the TS side).
- Kani bounded model checking (`cfg(kani)` harnesses in each module)
  proves, over bounded inputs: FAPI authorize never accepts a
  downgrade carrier, FAPI tokens are always DPoP-bound, the DPoP
  freshness window is exact and overflow-safe, sessions are never
  fresh past the absolute cap, constant-time equality is equality,
  PKCE length bounds hold.
- cargo-fuzz differential targets in `fuzz/` compare the parsers
  against independent reference implementations and assert the FAPI
  invariants on arbitrary input.
- CI (`.github/workflows/rout-crypto-core.yml`, path-filtered, not a
  required check): fmt, clippy `-D warnings`, tests, native release
  build, `wasm32-unknown-unknown` release build, Kani proofs, and
  short cargo-fuzz runs per target.

## Honest limits

- This crate is a **validation mirror**, not yet wired into the
  request path: live auth still runs the TS policy. Wiring it in
  (native sidecar or WASM in the enclave) is a separate, separately
  approved step; until then its value is a machine-checked second
  implementation that cannot drift silently (shared vectors + fuzz).
- Signature primitives stay with the caller behind
  `SignatureVerifier`; this crate proves the state machines around
  them, not Ed25519/ES256 themselves.
- Kani proofs are bounded (input ranges are stated in each harness);
  they complement, not replace, the Tamarin protocol models.
