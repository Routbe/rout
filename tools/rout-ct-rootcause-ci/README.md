# Track2 ctgrind root-cause — XChaCha20-Poly1305 & ML-DSA-65

ROUT / Delplanche. Draft-only, gen59 frozen, 0 merges / 0 deploys /
0 live changes. TEST keys only, v0-software, hardware_claim=false.

Draft #391 flagged XChaCha20-Poly1305 (1 error / 2 lines) and
ML-DSA-65 fips204 0.4.6 (31110 errors / 120 lines) under the
ctgrind method (Valgrind memcheck undefined-value tracking), but
suppressed the stack traces. This track isolates each flag to an
instruction/function, classifies it, and replaces the count-only
ratchet with a stack allowlist (`ct/expected.tsv` +
`scripts/check_expected.py`): any new flagged stack, or a count
above the deterministic observed maximum, fails CI.

Evidence: CI runs 53012868262 (pull_request) + 53012862155 (push),
head `b3286872`, identical counts in both. Runner CPU flags:
avx avx2 avx512f sse4_1 ssse3. Builds: autodetect-SIMD, soft
ChaCha20/Poly1305 backends (`--cfg *_backend="soft"`), and
x86-64-v3 (AVX2 compile-time). Leaky canary flagged (1 error).
Equivalence: fips204 0.4.6 vs 0.5.2 pk/sk/sig byte-identical +
cross-verify, 4 seeds x 2 messages.

## XChaCha20-Poly1305 — public verdict, no leak, no SIMD artefact

| op | errors | stack |
|---|---|---|
| seal (30 B and 1 KiB, SIMD + soft) | **0** | clean |
| open / open-soft / open-v3 / open-tampered / original (#391 shape) | **1** | `decrypt_inout_detached (chacha20poly1305 src/cipher.rs:90)` |

`cipher.rs:90` is `if self.mac.verify(tag).is_ok()`. The Poly1305
tag comparison itself is constant-time (`subtle::ct_eq` in
universal-hash); the single flagged conditional is the
accept/reject verdict branch that the AEAD API intentionally
returns. Tampered-tag open flags the identical instruction.
Sealing (ChaCha20 keystream + Poly1305 MAC, SIMD and soft,
30 B and 1 KiB) is fully clean, so there is no SIMD artefact and
no secret-dependent branch beyond the public verdict bit.
Gate: exactly that one stack, ratchet 1.

## ML-DSA-65 — decomposition of the 31110

Correct taint model first: in the serialized sk, `rho` (0..32)
and `tr` (64..128) are public; `K` (32..64) and `s1/s2/t0`
(128..) are secret. #391 tainted the seed, which over-taints
`rho` and everything derived from the public key in verify.

| op (fips204 0.4.6 / 0.5.2) | errors | meaning |
|---|---|---|
| original (#391: seed -> keygen+sign+verify) | 31110 / 31143 | reproduces #391 exactly |
| keygen only | 12759 / 12759 | ExpandS + ExpandA |
| deser only (secret sk ranges) | 4352 / 4353 | `is_in_range` per coefficient |
| deser+sign (online path) | 7327 / 7328 | deser + sign-internal |
| sign v3 (AVX2 compile-time) | 7327 / 7328 | identical: no SIMD/auto-vec artefact |

Unique stacks, classified:

1. **Public-data over-taint** — `coeff_from_three_bytes
   (conversion.rs:52)`, `z < q` in ExpandA. Input is `rho`,
   which is in the public key. Only flagged because the seed
   taint flows into `rho`. Not a leak.
2. **ExpandS rejection sampling (keygen, excluded by design)** —
   `coeff_from_half_byte (conversion.rs:99)`, `b < 9`, and
   `rej_bounded_poly (hashing.rs:183 / 243)`, `if let Ok(z0)`.
   Input is secret `rho'`, so this is not public data: timing
   reveals the rejection pattern of the SHAKE stream that
   expands `s1/s2`. fips204's stated constant-time contract
   explicitly excludes `rho'`/ExpandS (traits.rs), as does the
   Dilithium design. Residual risk is real but bounded to
   keygen: keygen belongs in the offline ceremony, never on an
   online edge. No stack outside the stated exclusions was
   found in keygen.
3. **`is_in_range` deserialize validation (constant outcome)** —
   `helpers.rs:26`, `w.iter().all(|&e| e >= -lo && e <= hi)`,
   4352 errors = (5+6+6) x 256 coefficients exactly. For a valid
   key every branch takes the same direction and the scan never
   short-circuits, so no secret information is revealed; it is
   a ctgrind-strict flag, not an exploitable leak. It is the one
   site outside fips204's stated exclusions. Fix demonstrated in
   this Draft (`range-old` vs `range-fixed`): branchless sign-fold
   `acc |= (e+lo) | (hi-e)`, the same shape fips204 0.5.2 already
   uses for its s1/s2 check (`encodings.rs:214`, the +1 error in
   0.5.2 deser is that check's single verdict branch). Upstream
   one-function patch recommended; until then deserialize at
   startup/ceremony, keep the `PrivateKey` struct in memory.
4. **Public rejection abort (signing loop)** —
   `sign_internal (ml_dsa.rs:280 / 316)` z/r0 norm check and
   `ml_dsa.rs:313-314 / 351-352` ct0-norm / hint-count check.
   These are the Fiat-Shamir-with-aborts `continue`s: iteration
   count is public by design and independent of the secret in
   the security proof. The norm computation itself
   (`infinity_norm`, `.abs()`/`.max()` in 0.4.6) produced **no**
   flagged stack on x86_64 opt-level 3 in either version
   (cmov / masked). fips204 0.5.1/0.5.2 masked it for other
   targets and overflow-checks builds (GHSA-76g4-mq38-7mcv,
   GHSA-p9j3-gfcv-m6fg); on this target the A/B counts differ by
   exactly the one new validation branch, nothing else.
5. **Public signature output** — `hint_bit_pack
   (conversion.rs:307 / 315)`, `h[i][j] != 0`: hint positions are
   published in the signature. `bcmp`/`spec_eq` and `use_hint`
   in the original op are verify over the tainted public key.
   Not leaks.
6. **SampleInBall (excluded by design, aborted attempts)** —
   `hashing.rs:68 / 110` `while j > i`, `hashing.rs:77,83 /
   119,125` indexed `c[j]` accesses. Input `c_tilde` is public
   in the accepted signature; for aborted attempts it is not
   published, so the shuffle pattern of an aborted attempt is
   observable in timing/addressing. fips204 documents this as
   non-secret-output sampling. Accepted residual, same class
   as (2); a constant-time SampleInBall would be an upstream
   change, not a local fork.

### Fix / disposition

- **No undisclosed real leak on x86_64.** Every flagged stack is
  public verdict, public data, constant-outcome validation, or
  inside fips204's stated constant-time exclusions
  (ExpandS `rho'`, signing rejection loop, SampleInBall,
  hint encoding).
- **Bump fips204 0.4.6 -> 0.5.2** where ML-DSA signing runs:
  byte-identical outputs proven here; fixes masked-norm/sign
  branches on non-x86_64 targets and overflow-checks builds.
  Already done in edge-tcb (#389) and genesis-v0 (#385);
  `crates/rout-crypto-core` on main still pins `=0.4.6` — that
  bump needs its own Draft/GO (supply-chain audit entries),
  not this isolated track.
- **`is_in_range` branchless fold** demonstrated clean here
  (`range-fixed` = 0 errors, equivalence incl. invalid inputs);
  recommend upstream, and keep deserialize out of the online
  signing path until then.
- **Gate**: stack allowlist + deterministic count ratchet in
  `ct/expected.tsv`; a new stack fails CI instead of silently
  fitting under a count ratchet as in #391.
- Keygen (ExpandS) stays offline/ceremony-only; signing abort
  count and hint positions are public by design.

## Golf1 edge — 0 secret XChaCha / ML-DSA signing paths

Live GitHub API scan (2026-12-31) of the Golf1 edge server
sources, pattern `XChaCha|ChaCha20Poly1305|try_sign|keygen|
PrivateKey|SigningKey|.sign(|decrypt|encrypt`:

- Draft #389 head `b1d914f9` (`tools/rout-edge-tcb/src/`,
  `crates/rout-kernel-sandbox/src/`, `deploy/systemd/`):
  22 files scanned, **0 hits**. ML-DSA-65 there is verify-only
  (`verify_ml_dsa_65`, `tuf_root::verify_one`, fips204 0.5.2,
  `Verifier` + `SerDes` only); no `chacha20poly1305` dependency
  in `tools/rout-edge-tcb/Cargo.toml`. Signing exists only in
  `examples/make_fixture.rs` (TEST seed fixture generator, not
  one of the `[[bin]]` edge binaries `rout-edge-fetch` /
  `rout-edge-activate`) — it must stay out of any edge image.
- Draft #370 head `b11d7edf` (launch-gate edge rust/caddy/
  controller): 9 files scanned, 3 hits, all false positives
  (`letsencrypt.org` in the Caddyfile). Edge rust is
  zero-dependency `rout-activate` + optional rustls
  `rout-fetch`; no XChaCha, no ML-DSA.
- The only XChaCha20-Poly1305 in the Golf1 site stack is the
  client-side PQ-envelope demo WASM (#380,
  `ops/tier-sss-20261230/site/wasm`, chacha20poly1305 0.11.0):
  browser-side, host-supplied randomness, no edge server key.
  Seal is ct-clean per above; open's only flag is the public
  tag verdict.
- Track 1B (2026-12-31): no isolated edge project is provisioned
  (OpenStack credential 404, only `rout-staging` exists), so
  there is no live Golf1 edge holding any secret key today.

Conclusion: Golf1 edge holds **0** secret XChaCha keys and **0**
ML-DSA signing keys; it verifies hybrid Ed25519+ML-DSA-65 root
manifests with public keys only. The ctgrind residuals above
therefore do not sit on the Golf1 edge attack surface; they
matter where signing actually happens (ceremony / core), under
the dispositions listed.
