# Crypto-core consolidation (Exit A) — scope and wiring plan

Status: core modules + tests + CI proven in `crates/rout-crypto-core`;
**not wired into the request path**. Live auth still runs the TS.
Each wiring step below needs its own akkoord; nothing here authorises
a live change.

## What moved into `rout-crypto-core` (no_std, forbid unsafe)

| TS path | Rust module | Byte-identical? |
|---|---|---|
| `@noble/hashes` SHA-2/HMAC/HKDF calls | `hash` (RustCrypto `sha2`, RFC 4231/5869 vectors) | yes |
| `auth/token-hash.server.ts`, `auth/session-token-hash.ts` | `token_mint` (caller-entropy mint, stored forms, rejection sampling) | yes, pinned |
| `protocol/dpop.ts` `verifyDpop` | `dpop_verify` + `dpop` (strict JWS/JSON, htu, jkt, ath, replay; dalek `verify_strict` behind `ed25519-verify`) | yes, stricter fail-closed (canonical b64url, duplicate JSON keys, small-order keys) |
| `crypto-enclave/opaque-wire.ts`, `auth/opaque-server.server.ts` | `opaque` (wire lengths, KSF floor, single-use state, setup subkeys, fake-record parity, sealed-state AAD) | derivation yes, pinned |
| `crypto-enclave/guest-vault.ts`, `recovery-mpc.ts` factorKeys | `prf_kdf` (guest PRF/signature derivation, factor seeds) | yes, pinned |
| `crypto-enclave/pqc-envelope.ts` | `envelope` (RVE1 layout, kind→holder matrix, kid, AAD, seal/open machine) | framing/kid yes, pinned |
| `evidence/ers.ts`, `sign/pades/hybrid-lta.ts`, `sign/pades/der.ts` | `pades_ers` (hash trees, renewals, strict DER, hybrid signer policy, imprints) | tree root yes, pinned |

Pinned values are asserted on both sides: Rust unit tests and
`src/lib/oauth/crypto-core-vectors.test.ts` (live TS implementations).

## What deliberately did not move

- ML-KEM-1024 + X25519 KitchenSink and XChaCha20-Poly1305 (noble, in
  the enclave) — behind `EnvelopePrimitive`.
- OPAQUE ristretto255/3DH/Argon2id engine (pinned Wasm) — behind
  `OpaqueEngine`.
- ML-DSA-65 signing/verification and CMS/PDF plumbing — policy and
  imprints moved, primitives did not.
- RNG: the core owns none. Minting/sealing take caller entropy
  (OS CSPRNG / `crypto.getRandomValues`); a silent in-crate fallback
  would be a downgrade.

Reimplementing any of these in-crate without an audited Rust
primitive and a separate review would weaken, not consolidate.

## Verification gates

- `cargo test --all-features`, clippy `-D warnings`, fmt, native +
  `wasm32-unknown-unknown` release builds.
- Kani bounded proofs per module (policy/state/parser invariants).
- cargo-fuzz: 6 targets, 60 s each in CI (differential + invariant).
- dudect timing-leak gate: Welch-t |t| ≤ 10 for the constant-time
  comparisons, `--self-test` artificial leak must be detected.
  Statistical, shared-runner threshold; structural guarantee remains
  `subtle::ConstantTimeEq`.

## Wiring plan (each step separate akkoord, shadow first)

1. **Shadow mode**: compile to WASM for the crypto worker / native
   sidecar for the server; run DPoP verify + token-hash alongside TS
   on live inputs, compare outcomes, log divergence only. No
   decision changes hands.
2. **Server DPoP + token stored-forms** switch to the core
   (pure functions, byte-identical outputs, replay cache stays
   db/0295). Rollback = flag.
3. **PRF-KDF + envelope framing** in the crypto worker; noble
   KEM/AEAD stays behind `EnvelopePrimitive` via the worker bridge.
4. **OPAQUE state machine** around the pinned Wasm engine (client
   and server); setup subkeys from `SetupKeys`.
5. **PAdES/ERS verification** path (tree walk, DER, signer policy);
   CMS construction stays TS until an ML-DSA Rust primitive is
   chosen and reviewed.
6. Only after a surface runs on the core in production: delete the
   TS implementation for that surface, keeping the shared vectors
   as regression pins.

## Risks / open questions for wiring

- ed25519-dalek `verify_strict` vs noble ZIP-215: proofs noble
  accepts with small-order/malleable components will be refused.
  Shadow mode must quantify whether any legitimate client produces
  such proofs (none expected from ROUT's own minting).
- Strict canonical base64url and duplicate-JSON-key refusal have
  the same shadow-mode question for third-party DPoP clients.
- WASM size / worker startup budget for the all-features build.
- Whether the dudect gate should become a required check (needs
  Jona's akkoord; currently path-filtered, non-required).
