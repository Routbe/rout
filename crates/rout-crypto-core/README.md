# rout-crypto-core

ROUT's consolidated crypto core: policy type-state machines plus the
critical crypto paths in `no_std` Rust, **wired live** through two
pinned reproducible WASM engines (`wasm/rout-crypto`,
`wasm/rout-opaque`; see `docs/security/CRYPTO-CORE-CONSOLIDATION.md`).
`#![forbid(unsafe_code)]`, exact-pinned dependencies, pinned
toolchain 1.95.0. Builds native and for `wasm32-unknown-unknown`.

Feature split is the verification boundary: default features are
the pure policy/state/parser code (Kani symbolic + cargo-fuzz run
there); feature `primitives` adds the real crates (opaque-ke,
argon2, ml-kem, x25519-dalek, chacha20poly1305, aes-gcm,
aes-gcm-siv, ed25519-dalek, fips204 ML-DSA-65, p256, sha3, cms,
x509-cert) and the live engines. Production never runs a
default-features build.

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

- **Backup diode** (`backup`, feature-gated, off by default): Exit D
  chunked backup sealing — per-object DEK wrapped by OpenBao Transit
  and by a 2-of-3 Shamir-split DR root key, AES-256-GCM-SIV /
  XChaCha20-Poly1305 chunks, BLAKE3 Merkle DAG, Ed25519+ML-DSA-65
  hybrid-signed manifests, put-only writer traits. Design and honest
  activation gaps: `docs/security/BACKUP-DIODE.md`. The default build
  does not compile this module or its dependencies.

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
  normalisation. The ristretto255/3DH/Argon2id engine itself is
  `opaque_engine` (opaque-ke + argon2) behind the `wasm/rout-opaque`
  ABI shim.
- **WebAuthn-PRF KDF** (`prf_kdf`): guest-vault derivation
  (PRF + deterministic-signature fallback, method/credential-bound
  HKDF, scope hash, PRF salt/challenge) and recovery factor seeds,
  byte-identical to `guest-vault.ts` / `recovery-mpc.ts`.
- **Envelope** (`envelope`): RVE1 header/layout, exhaustive
  kind→holder policy matrix (holder derived from kind, no parameter
  to get wrong), kid derivation, AAD construction, bounds, seal/open
  state machine with constant-time kid check and a single
  indistinguishable opening error. The production
  `EnvelopePrimitive` is `primitives::Rve1Primitive` (ml-kem +
  x25519-dalek + sha3 KitchenSink, XChaCha20-Poly1305),
  byte-compatible with the deleted noble construction.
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
  stability), |t| < 4.5, with a `--leaky-canary` artificial leak
  that must go red (CI archives both runs as an artifact).
  Statistical evidence, not proof.
- CI (`.github/workflows/rout-crypto-core.yml`, path-filtered, not a
  required check): fmt, clippy `-D warnings` (all features/targets),
  tests (all features), native + wasm32 release builds, Kani proofs,
  short cargo-fuzz runs per target, dudect gate.

## Honest limits

- PAdES/TSA verification accepts Ed25519, ML-DSA-65 and P-256
  ECDSA; RSA/P-384/P-521 TSA signatures are refused fail-closed
  (no RSA verifier in the core, no TS fallback). Revisit with the
  QTSP adapter.
- Kani proofs are bounded and cover the pure policy code, not the
  primitive crates; dudect is statistical. Neither replaces the
  Tamarin protocol models or a human audit.
- The core owns no RNG: entropy is caller-supplied
  (`crypto.getRandomValues` in the TS hosts).
