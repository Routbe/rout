# rout-crypto-core

ROUT's consolidated crypto core: policy type-state machines plus the
critical TS crypto paths moved into `no_std` Rust. `#![forbid(unsafe_code)]`,
exact-pinned dependencies (`zeroize`, `subtle`, `sha2`, optional
`ed25519-dalek`), pinned toolchain 1.95.0 — same conventions as the
wasm crates and `tools/rout-verify`. Builds native and for
`wasm32-unknown-unknown`.

## Policy state machines (validation mirror)

- **Token** (`token`): `AccessToken<Unverified>` → `Verified` only via
  signature verification plus the claim policy mirrored from
  `src/lib/oauth/token-policy.ts`.
- **DPoP** (`dpop`): `Unverified` → `SignatureVerified` → `Consumed`;
  claim binding and jti consumption in one move, proofs not `Clone`.
- **FAPI** (`fapi`): mirror of `src/lib/oauth/fapi-profile.ts`.
- **Session** (`session`): `Active` → `Revoked`/`Expired`, terminal
  states authorize nothing.
- **PKCE/redirect** (`pkce`), **Secrets** (`secret`): zeroize-on-drop,
  redacted `Debug`, no `Clone`.

## Consolidated crypto paths (Exit A)

- **Hash/KDF** (`hash`): SHA-256/384/512 (RustCrypto `sha2`),
  HMAC-SHA-256, HKDF-SHA-256 extract/expand, strict canonical
  base64url/base64/hex. RFC 4231/5869 + FIPS vectors.
- **Token mint/hash** (`token_mint`): opaque-token mint from caller
  entropy, stored SHA-256 forms byte-identical to
  `token-hash.server.ts` / `session-token-hash.ts`, rejection-sampled
  session-token mint (248 bound), constant-time stored-form verify.
  The core owns no RNG — entropy is the caller's CSPRNG, by design.
- **DPoP verify** (`dpop_verify`): full RFC 9449 compact-JWS parsing
  (bounded strict JSON: duplicate keys, non-integer `iat`, private
  `d` in the header all refused), `htu` normalisation (path case
  never folds), RFC 7638 thumbprint, `ath` binding, end-to-end
  verify + jti consumption. Feature `ed25519-verify` adds
  ed25519-dalek `verify_strict` (stricter than noble's ZIP-215
  default: small-order/malleable proofs fail closed); without it the
  caller's `SignatureVerifier` is used, keeping Kani/fuzz builds free
  of curve arithmetic. CI builds/tests `--all-features`.
- **OPAQUE state** (`opaque`): RFC 9807 wire lengths, KSF floor
  (Argon2id ≥64 MiB/4 passes/1 lane), single-use move-only
  client/server state, setup subkey derivation (HKDF/HMAC,
  byte-identical to `opaque-server.server.ts`), fake-record
  credential-id parity, sealed-KE2-state AAD/framing, e-mail
  normalisation. The ristretto255/3DH/Argon2id engine stays the
  pinned Wasm module behind `OpaqueEngine` — reimplementing it here
  would be a downgrade.
- **WebAuthn-PRF KDF** (`prf_kdf`): guest-vault derivation
  (PRF + deterministic-signature fallback, method/credential-bound
  HKDF, scope hash, PRF salt/challenge) and recovery factor seeds,
  byte-identical to `guest-vault.ts` / `recovery-mpc.ts`.
- **Envelope** (`envelope`): RVE1 header/layout, exhaustive
  kind→holder policy matrix (holder derived from kind, no parameter
  to get wrong), kid derivation, AAD construction, bounds, seal/open
  state machine with constant-time kid check and a single
  indistinguishable opening error. ML-KEM-1024+X25519 KitchenSink +
  XChaCha20-Poly1305 stay behind `EnvelopePrimitive` (noble in the
  enclave today).
- **PAdES-LTA/ERS** (`pades_ers`): RFC 4998 reduced hash-tree
  build/verify and both renewal imprints with real digests, strict
  DER TLV reader (definite minimal lengths only) + SET sorting,
  hybrid signer policy (exactly Ed25519 + ML-DSA-65, both
  timestamped and SPKI-pinned; classical-only is a refused
  downgrade), ByteRange/signature-timestamp imprints.

## Verification

- Unit tests with RFC vectors and pinned values; the same pinned
  values are asserted through the live TS implementations in
  `src/lib/oauth/crypto-core-vectors.test.ts`, so the Rust core
  cannot silently diverge from the TS it consolidates.
- Kani bounded model checking (`cfg(kani)` harnesses per module):
  FAPI downgrade impossibility, DPoP freshness exactness, KSF floor,
  wire-length exactness, holder-matrix totality, DER non-overrun,
  base64url round-trip, rejection-sampling bound, and more.
- cargo-fuzz targets in `fuzz/`: policy differential fuzz plus
  invariant fuzz over the DPoP parser/htu normaliser, RVE1 header,
  DER reader, ERS walk, base64url codec, stored-token form and
  OPAQUE shapes.
- dudect timing-leak gate (`examples/dudect_ct.rs`, CI job):
  Welch-t over interleaved fixed-vs-random classes for the
  constant-time comparisons (ath, kid, stored token, signature
  stability), |t| ≤ 10 on shared runners, with a `--self-test`
  artificial leak that must be detected. Statistical evidence, not
  proof; complements `scripts/audit-dudect.ts` on the TS side.
- CI (`.github/workflows/rout-crypto-core.yml`, path-filtered, not a
  required check): fmt, clippy `-D warnings` (all features/targets),
  tests (all features), native + wasm32 release builds, Kani proofs,
  short cargo-fuzz runs per target, dudect gate.

## Honest limits / wiring plan

- This crate is **not yet wired into the request path**: live auth
  still runs the TS. Wiring is a separate, separately approved step
  per surface (see `docs/security/CRYPTO-CORE-CONSOLIDATION.md`):
  server-side DPoP/token-hash via a native sidecar or WASM in the
  enclave first (pure functions, byte-identical outputs), then
  PRF-KDF/envelope framing in the crypto worker, then OPAQUE state
  and PAdES/ERS verification. Until a surface is wired, its value is
  a machine-checked second implementation pinned to the TS by
  shared vectors.
- Primitives behind traits (ML-KEM/XChaCha, OPAQUE engine, ML-DSA)
  are not reimplemented here; the trait seams are where a future
  Rust primitive lands without changing callers.
- Kani proofs are bounded; dudect is statistical. Neither replaces
  the Tamarin protocol models or a human audit.
