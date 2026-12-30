# WP4 — ROUT-POLICY-V1 + Browser Armour — REPORT

ROUT / Delplanche. Scope honoured: exclusive dir only; production gen59
frozen; 0 deploys/merges/tokens/revokes/paid/DNS/live; Routbe/rout main,
PRs #339/#343/#345–#354 and marathon tracks untouched.

## Verdict

| Item | Result |
|---|---|
| Canonical binary policy object (bounded parser, fixed order, caps, no trailing bytes) | **PASS** |
| Ed25519 verification (vetted crate, `verify_strict`) | **PASS** — ed25519-dalek 2.2.0 was available in the local registry cache; no home-grown crypto |
| Monotone policy_epoch anti-rollback store | **PASS** |
| Transparency-log anchoring record (hash chain) | **PASS** |
| Native-Only Lock flag | **PASS** |
| Adversarial negative tests (BCC inject / PGP swap / rollback / tamper any field) | **PASS** |
| Deterministic encoding golden vectors | **PASS** (golden computed independently via Python struct/hashlib) |
| Browser-armour middleware + tests | **PASS** |
| cargo test (release) / clippy `-D warnings` / fmt `--check` | **PASS** — 19/19 tests (14 adversarial + 5 browser), 0 warnings |
| cargo-fuzz smoke | **PASS** — 2,612,273 runs in 16 s, 0 crashes (seed corpus = golden canonical bytes; generated corpus cleaned, seed kept) |
| Deterministic mutation fuzz loop (in tests) | **PASS** — 20,000 parser runs (no panic) + ~2,000 accept-path mutations, 0 accepted |
| Kani proof | **BLOCKED** — harnesses present (`src/kani_harnesses.rs`, cfg-gated), but CBMC unwinding explodes on iterator/memchr loops in `valid_subject`: 280 s timeout at default unwind, 110 s timeout at `unwind(20)`, unwinding-assertion failure at `unwind(8)`. No verdict claimed. |

## Design

- `#![forbid(unsafe_code)]`, release `overflow-checks = true`.
- Deps (pinned, offline-resolved from local cache): `ed25519-dalek =2.2.0`
  (default-features off, `std`), `sha2 =0.10.9`. Nothing else.
- Wire format: `ROUTPOL1` magic, version, flags (bit0 Native-Only Lock,
  bit1 PGP present, reserved bits rejected), epoch/issued/expires u64 BE,
  subject (1–64), mail_bcc (0–254, header-injection-shaped values
  non-canonical), PGP fingerprint 32 B (zero iff flag clear),
  prev_anchor_hash 32 B, signer_key_id 16 B, Ed25519 signature 64 B.
  Total cap 1024 B canonical; parser borrows subject/BCC slices
  (zero-copy), rejects truncation/oversize/reserved flags/trailing bytes.
- Accept order (fail-closed, state changes only on full success):
  size → parse → `verify_strict` → time window (expiry, 300 s future-skew
  cap, ≤366 d validity) → idempotent exact re-delivery → chain head match
  → epoch strictly greater. Equal-epoch-different-content = rollback.
- Anchor: `SHA256("ROUT-POLICY-ANCHOR-V1\0" ‖ prev ‖ canonical ‖ sig)`;
  next policy must name it as `prev_anchor_hash`; `verify_anchor_chain`
  checks linkage + strictly increasing epochs from genesis `[0;32]`.
- `effective_bcc` / `effective_pgp_fingerprint` take the DB-proposed value
  as an argument and deliberately ignore it: only the accepted signed
  policy is a source. `authorize_client` denies Web under Native-Only Lock.
- Browser armour (framework-free header-list API): duplicate Cookie header
  and duplicate cookie names rejected; session-cookie shadowing under
  non-`__Host-` names rejected; mutations require `Sec-Fetch-Site:
  same-origin` (missing = reject, duplicates = reject, unknown values =
  reject); `__Host-` requires Secure + `Path=/` + no Domain, `__Secure-`
  requires Secure; response requires exact COOP `same-origin`, COEP
  `require-corp`, CORP `same-origin`, `Origin-Agent-Cluster: ?1`, no
  duplicates, no duplicate Set-Cookie names; frontend transparency
  manifest digest (domain-separated SHA-256 over sorted `path\0hex\n`,
  duplicate/traversal paths invalid) checked against a pinned digest with
  no-early-exit comparison.

## Adversarial coverage (exact)

- Tamper: 2 bit-flips × every byte of the 186-byte signed object
  (372 mutations) — all rejected, store state unchanged.
- Truncation at every length; trailing byte appended; trailing byte
  inside canonical part validly signed — all rejected.
- Attacker-key-signed BCC injection and PGP swap at higher epoch —
  `BadSignature`. DB-proposed BCC/PGP ignored.
- Rollback (lower epoch, correctly chained + signed), equal-epoch
  conflict, replay after advancing, forked chain head — rejected.
- Native-Only Lock flag cleared without key — `BadSignature`; Web denied,
  Native allowed under lock.
- Reserved flags / PGP flag mismatch validly signed — parser rejects.
- Browser: each mutation method × {same-site, cross-site, none, missing,
  duplicate, unknown value}; each `__Host-` requirement individually;
  weakened/missing/duplicate armour headers; manifest asset swap, extra
  file, duplicate path, traversal paths, bad digest hex.

## Honest gaps / not claimed

- Kani: BLOCKED as above (NOT RUN to verdict ≠ PASS).
- Epoch-store persistence is the caller's job: `(epoch, head)` must live
  in storage the web/DB tier cannot rewrite; this crate only defines the
  state machine (`from_persisted` restore included).
- Signer key pinning/rotation and transparency-log publication (witnessing)
  are out of scope; `signer_key_id` identifies the pinned key, the
  `PolicyVerifier` trait is the seam.
- Browser armour is a reference implementation over header lists, not
  wired into any live stack (gen59 freeze).
- BCC validation is canonical-form only (single `@`, dotted domain, no
  header-injection characters), not full RFC 5322.

## Files

`Cargo.toml`, `Cargo.lock`, `src/{lib,policy,browser,kani_harnesses}.rs`,
`tests/{adversarial,browser}.rs`, `fuzz/{Cargo.toml,Cargo.lock,
fuzz_targets/parse_policy.rs,corpus/parse_policy/golden-canonical}`,
`REPORT.md`. Build artifacts removed.
