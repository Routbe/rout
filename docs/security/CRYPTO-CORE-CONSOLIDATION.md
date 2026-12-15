# Crypto-core consolidation (Exit A) — wired state

Status: **wired**. The named live surfaces run in Rust
(`crates/rout-crypto-core`, feature `primitives`) compiled to two
pinned, reproducible WASM engines; the noble TS implementations of
those surfaces were deleted in the same change, not shadowed.
There is no TS fallback: if an engine cannot load or its SHA-384
pin does not match, the operation fails closed.

## Engines

| Engine | Source | Host | Surfaces |
|---|---|---|---|
| `rout-crypto.wasm` (598 KiB, ABI 1, framed calls) | `wasm/rout-crypto` over core `primitives` | `src/lib/crypto-core/engine.ts` (sync compile, pin-checked, fresh fixed 4 MiB memory per call, zero-fill in `finally`, host-supplied entropy, no RNG import, no `memory.grow`) | DPoP verify/create, token mint/hash, session-token stored form, guest PRF-KDF + recovery factor seeds, RVE1 envelope, AEAD, Ed25519/ML-DSA-65/P-256, hybrid PAdES-LTA build/verify, RFC 3161 timestamp verify, SHA-2/SHA-3/SHAKE, HKDF-SHA256 |
| `rout-opaque.wasm` (ABI 2, unchanged exports) | `wasm/rout-opaque` shim over core `opaque_engine` + `sss.rs` | `src/lib/crypto-enclave/opaque-engine.ts` (async compile, pin-checked, fresh fixed memory, zero-fill) | OPAQUE client/server (opaque-ke 4.0.1, ristretto255 + SHA-512 3DH, Argon2id KSF floor 64 MiB/t≥4), raw Argon2id, Shamir split/combine |

Both modules are reproducible from official rustup rustc 1.95.0
(commit + LLVM pinned in `build.sh`), `--locked`, path-remapped;
CI rebuilds each twice and compares bytes, base64 copy and pin
(`wasm-reproducible.yml`). The OPAQUE pin changed with this
consolidation because the engine logic moved into the core; the
wire format, ABI and error codes did not.

Sync compilation of `rout-crypto` is deliberate: envelope/PRF run
in the crypto worker and DPoP/token on the server, so existing
sync APIs keep their signatures. The module must never be
imported on the browser main thread (no `wasm-unsafe-eval` in CSP
there; Chrome caps sync compile). Callers are the crypto worker,
server-only handlers and tests.

## Real crates, byte-compatible

Exact pins in `crates/rout-crypto-core/Cargo.toml`:
`opaque-ke =4.0.1`, `argon2 =0.6.0`, `ml-kem =0.3.8`,
`x25519-dalek =2.0.1`, `chacha20poly1305 =0.11.0`,
`aes-gcm =0.11.1`, `aes-gcm-siv =0.12.1`, `ed25519-dalek =2.2.0`,
`fips204 =0.4.6` (ML-DSA-65), `p256 =0.14.0`, `sha3 =0.11.0`,
`cms =0.2.3` + `x509-cert =0.2.5` + `der =0.7.10` (stable pair;
not the 0.3 release candidates), `sha2 =0.10.9`.

Byte compatibility with the deleted noble implementations is
pinned by vectors generated from noble before deletion and
asserted in Rust tests + `src/lib/crypto-core/engine.test.ts` +
`src/lib/oauth/crypto-core-vectors.test.ts`:

- RVE1 KitchenSink KEM (label, SHAKE256 seed expansion 64+32,
  encapsulate entropy split, HKDF-SHA512 combiner preimage):
  public-key hash, shared secret and kid identical; envelopes
  sealed by noble open in Rust and vice versa (existing stored
  envelopes keep opening).
- XChaCha20-Poly1305 and AES-256-GCM ciphertexts identical;
  AES-256-GCM-SIV per RFC 8452.
- ML-DSA-65 deterministic signature (zero hedging entropy)
  identical to noble; live signing uses host CSPRNG hedging
  entropy, so live signatures differ run to run as FIPS 204
  intends.
- Ed25519 keys/signatures identical; verification is
  `verify_strict` (small-order keys refused — stricter than the
  old noble verify, fail-closed).
- Token/session stored forms, DPoP jkt/ath/htu, guest scope and
  PRF derivations, factor seeds: identical pinned values.
- OPAQUE wire lengths and KSF floor unchanged; full
  register/login roundtrip, wrong-password and fake-record
  paths tested in Rust and through the WASM host.

## Feature split = verification boundary

Default features are the pure policy/state/parser code: Kani
symbolic harnesses and cargo-fuzz targets run there, so model
checking never has to reason about curve/KEM arithmetic.
Feature `primitives` adds the real crates and live engines; the
WASM crates and CI `--all-features` use it. Production never
runs a default-features build.

## Verification gates (CI)

- `rout-crypto-core.yml`: fmt, clippy `-D warnings` (core +
  both WASM crates), `cargo test --all-features`, native + wasm32
  release builds, Kani `--lib` (symbolic, default features),
  cargo-fuzz 6 targets × 60 s, dudect gate.
- dudect: Welch |t| < 4.5 per constant-time comparison
  (1200 interleaved batches, top 1% cropped). The leaky canary
  (`--leaky-canary`, early-exit compare + per-byte spin) must go
  red: CI requires exit 2 and archives both runs as the
  `dudect-rout-crypto-core` artifact. Statistical evidence on a
  shared runner, not a proof; structural guarantee remains
  `subtle::ConstantTimeEq`.
- `wasm-reproducible.yml`: both engines rebuilt twice,
  byte-compared against committed module + base64 + pin.
- Required checks (Type check, Tests, Build, Dependency review,
  rout-opaque, verify, tlc, rout-zk) and the Vercel gate run on
  the same head; the TS test suites for every wired surface are
  the regression gate.

## Honest scope and profile decisions

- PAdES/TSA verification accepts Ed25519, ML-DSA-65 and P-256
  ECDSA CMS signatures. RSA/P-384/P-521 TSA signatures are
  refused fail-closed (`bad-signature`): the core carries no RSA
  verifier and a TS fallback would undo the consolidation. This
  narrows the old `rfc3161.ts` verifier; revisit with the QTSP
  adapter, whose TSA profile decides the real requirement.
  `verifyHybridPadesCms` no longer echoes the embedded signature
  timestamp token bytes (`tokenDer` is empty there; the document
  timestamp verifier returns the token it was given).
- `createDpopProof` now throws on a malformed URL/method/jti
  instead of signing an unnormalised `htu`.
- EUDI DPoP/JOSE signature verification (ES256/EdDSA) and its
  hashes run in the engine; JOSE JSON parsing stays TS (not a
  cryptographic primitive). Other noble users outside the named
  surfaces (zkdb, vault HPKE, transparency, hybrid-jws, …) were
  not in this consolidation's scope and still run TS; each is a
  separate wiring decision.
- Guest-vault record encryption stays WebCrypto AES-256-GCM with
  a non-extractable key (browser key custody); only the PRF-KDF
  derivation moved. Recovery-mpc shard sealing still uses noble
  XChaCha/Ed25519 outside `factorKeys`/login-key derivation.
- Bundle cost: `rout-crypto.wasm` base64 (~800 KiB) ships in
  the crypto-worker and server bundles that import the wired
  surfaces. That is the price of one audited engine instead of
  per-surface TS; it is not loaded on the main thread.
- dudect is statistical; Kani covers the pure policy code, not
  the primitive crates (those carry their own upstream proofs/
  audits and our byte-compatibility vectors).
