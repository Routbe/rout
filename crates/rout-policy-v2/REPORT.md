# ROUT-POLICY-V2 — Deepening 1 REPORT

ROUT / Delplanche. Scope honoured: gen59 frozen; 0 deploys/merges to
main/live/DNS/tokens; PRs #339, #343, #345–#354 untouched; isolated
Draft branch, new paths only (`crates/rout-policy-v2/`,
`formal/rout-policy/`, both verified absent on main before push).

Upgrade of 48h WP4 ROUT-POLICY-V1 (Ed25519-only, Kani BLOCKED) to V2.

## Verdict

| Item | Result |
|---|---|
| Hybrid Ed25519 AND ML-DSA-65 (fixed alg pair + fixed sig slots, no OR/single/V1 downgrade) | **PASS** — exactly-one-valid tests both ways rejected, stripped slot rejected, V1 magic + 4 downgrade pairs rejected at parse |
| `#![forbid(unsafe_code)]`, zero-alloc parser/decisions | **PASS** — borrowed slices, fixed arrays, stack buffers |
| WebAuthn/Passkey COSE envelope (bounded CBOR, allowlist -8/-7/-49exp, hash+alg bound in signed policy) | **PASS** — Ed/ES256/ML-DSA envelopes, RS256/dup/indefinite/trailing/unknown-label/bad-shape rejected, swapped passkey rejected |
| Monotone epoch anti-rollback + hash-chain anchor | **PASS** — rollback/equal-conflict/fork/replay rejected, idempotent exact re-delivery |
| RFC 6962/C2SP checkpoint binding (shrink/equivocation reject, growth only with consistency proof) | **PASS** — inclusion all indices sizes 1–16, consistency all pairs 1≤old<new≤16 vs real trees, forked root rejected; C2SP canonical parse (leading-zero/CRLF/no-sig/non-canonical b64 rejected); store-level shrink/equivocation/unproven-growth rejected, proven growth accepted |
| Native-Only Lock | **PASS** — web denied, native allowed; DB-proposed BCC/PGP ignored |
| cargo test --release / clippy -D warnings / fmt --check | **PASS** — 15/15 tests (8 adversarial + 7 KAT/checkpoint/COSE) |
| KATs for abstracted verify primitives | **PASS** — Ed25519 RFC 8032 TEST 1; ML-DSA-65 deterministic seed, pinned VK SHA-256 `a4e955b9…b2` (regression pin; upstream ACVP not re-claimed), context separation |
| Deterministic mutation fuzz (in tests) | **PASS** — 20,000 parser runs (3 parsers) no panic + 300 accept-path mutations 0 accepted; tamper sweep every canonical byte rejected |
| cargo-fuzz smoke | **PASS** — ~389k runs, 0 crashes (3 parsers) |
| Kani compositional proof | **PASS — 12/12 harnesses SUCCESSFUL** (exact list below) |
| Tamarin shards + mutants | **PASS** — 3 shards verified (auth 11 steps, chain 39, checkpoint 8; exists-trace each), 3/3 mutants falsified as expected (tamarin-prover 1.12.0) |

## Kani harnesses (exact, all VERIFICATION SUCCESSFUL)

Abstracted: only the two signature-verify primitives, via an oracle
verifier (symbolic boolean = "both valid" / "at least one invalid";
AND composition itself is in `HybridKeys::verify_both`, covered by
exactly-one-valid adversarial tests). Everything else — parser, epoch,
checkpoint, lock, destination, accept state machine — is the real code.

1. `epoch_monotone` — new-epoch accept ⇒ strictly greater; equal ⇒ exact-anchor re-delivery only.
2. `checkpoint_no_rollback_no_equivocation` — shrink / same-size root change ⇒ Reject; growth ⇒ proof required.
3. `native_only_lock_exact`
4. `flags_and_alg_pair_exact`
5. `cose_allowlist_exact` — exactly {-8,-7,-49}.
6. `subject_validator_bounded` (≤16 B symbolic)
7. `bcc_validator_bounded` (≤20 B; one '@', no injection bytes)
8. `parser_never_panics_short` (arbitrary ≤48 B)
9. `parser_structured_symbolic` (symbolic flags/epoch/subject/BCC)
10. `v1_and_downgrade_always_rejected`
11. `failed_verify_never_accepts` (arbitrary ≤256 B, oracle=false, state unchanged)
12. `signed_rollback_never_accepts` (oracle=true, symbolic epoch < accepted, state unchanged; 180.8 s)

Notes: V1's Kani block (iterator/memchr unwinding) is resolved by
index-loop validators + compositional decision functions + fail-fast
accept ordering (epoch/chain/checkpoint decided before anchor hashing).
`sha2` uses `force-soft`: SHA-NI intrinsics are unsupported by Kani
(observed UNDETERMINED) and are removed from the verified surface.

## Honest gaps / not claimed

- COSE ML-DSA-65 alg `-49` is experimental/draft-stage, pinned in code.
- Persistence of (epoch, head, checkpoint) and signer/witness key
  pinning/rotation are caller seams, not implemented here.
- C2SP parser checks canonical shape; witness cosignature cryptography
  is the log/witness layer's job.
- ML-DSA-65 crate is RustCrypto `ml-dsa 0.1.3` (young); libcrux-ml-dsa
  is the alternative to evaluate before live use. No FIPS validation
  claimed for either.
- Not wired into live stack (gen59 freeze); merge/deploy needs own GO.
