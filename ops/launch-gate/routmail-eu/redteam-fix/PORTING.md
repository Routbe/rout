# Port-back readiness — red-team fixes to Draft PRs (2026-12-30)

Local only. 0 push, 0 merges, gen59 frozen, PQ PRs #339/#343/#345–#354
untouched. Parent decides stacked-PR vs push-to-branch per item below.

## Re-verification (this tree, 2026-12-30)

- `cargo run --offline -- --strict` → exit 0, TOTAL PASS 466/466
  (smtp 51, mime 20, firewall 5, dkim 53, spf 41, mxss 76, css 31,
  pdf 44, policy 32, cookie 41, ssrf 72). `KNOWN_FAILURES` empty.
- `cargo test --offline --workspace` → 67 passed, 0 failed, 1 ignored.
- `mutations-result.txt` on disk: killed 41/41, survived 0, errored 0
  (not re-run in this pass; file is the pinned result, regenerate with
  `PATH=$HOME/.cargo/bin:$PATH python3 mutations.py`).
- Corpus `src/corpus.rs` sha256
  `17a0af2fc381ac7461d5d4c0530b17d2ff985eaf0de9d820112b3b375c097e34`.

## Live Draft state (read-only GitHub API, custom.github-pat helper)

All four open + draft + mergeable=true at check time:

| PR | head | base | note |
|---|---|---|---|
| #365 post | `draft/tier-s-post-engine-strict` @ `afafc7954e74` | `draft/rout-post-engine` @ `d4e8adb43561` | url.rs already +571/−82 vs its base |
| #367 mail | `draft/rout-mail-engine-deepening2` @ `4ab46a97faad` | `draft/rout-mail-engine-zero-disk` @ `c77e0414d17d` | new `dkim_verify.rs` (+780), dkim.rs only +25/−2 |
| #368 core | `draft/rout-core-suite-tier-s3` @ `4bd6bb2e062e` | `draft/rout-core-suite` @ `833a778182a4` | pdfsign.rs NOT touched; new pdfxref/pdfdiff |
| #369 policy | `draft/rout-policy-v2-20261230` @ `a72be049ddfb` | `main` @ `e4f4c7549e90` | new crate `rout-policy-v2`; NO browser/cookie code at all |

**The assumed 1:1 mapping only holds cleanly for PDF.** Details per fix:

## 1. SSRF 19 → #365 (post) — MERGE, do not overwrite

- Fixed file: `vendor/rout-post-engine/src/url.rs` (841 lines, sha256
  `62daa20c…b4540`), vendored from #359 head `937dd7ff`.
- Destination: `crates/rout-post-engine/src/url.rs` on #365 head
  (1100 lines, sha256 `242ea82a…dfb86`) — Tier-S strict round already
  rewrote it (IDN/redirect blocking). Raw diff vs fixed file: ~920
  diff lines. A blind copy would regress #365's strict tokenizer work.
- Port = transplant only: `is_non_public_host` (all IPv4 spellings:
  dotted/short/octal/hex; IPv6 incl. v4-mapped/compatible, 6to4,
  NAT64; localhost/.local/.internal/.home.arpa) into #365's
  `sanitize_link` path, wrapper fail-closed (destination param not
  unwrapping to http(s) ⇒ drop whole link), percent-decoded-tail
  scheme check, plus the unit tests from the fixed file.
- Re-proof owed on #365: ssrf suite 72/72 against the merged file +
  #365's own `tests/strict.rs` still green (differential idempotence
  may interact with wrapper dropping).
- Risk (fetcher): DNS-rebinding is undecidable in this no-DNS crate.
  Any server-side fetch/preview/unfurl MUST re-check the resolved
  address against the same non-public ranges at connect time
  (pin resolved IP, re-validate on redirect). Until that fetcher
  check exists, this fix is link-emission hygiene, not SSRF closure.

## 2. DKIM 15 → #367 (mail) — SPLIT across two files, API migration

- Fixed file: `vendor/rout-mail-engine/src/dkim.rs` (1083 lines,
  sha256 `7bd5096d…2758`), vendored from #362.
- Destination is split: #367 head `crates/rout-mail-engine/src/dkim.rs`
  (805 lines, sha256 `c5a86a2e…9799`, ~418 diff lines vs fixed) AND new
  `crates/rout-mail-engine/src/dkim_verify.rs` (780 lines,
  `parse_signature`/`verify_dkim`/`sign_dkim`, own `DkimPolicy`/
  `DkimVerifyError`). Neither contains `verify_at` or
  `TemporalTagRequiresClock` yet.
- Port = decide canonical verifier first (dkim.rs `verify` vs
  dkim_verify.rs `verify_dkim` — two verifiers in one crate is a
  finding in itself), then apply tag policy to the canonical one:
  duplicate/malformed/case-variant tags rejected, `v=1`, explicit
  `c=relaxed/relaxed`, refuse `l=`, non-`dns/txt` `q=`, `i=` outside
  `d=`, invalid `s=`/`d=`, oversigning instance counts, signer
  refusals. ARC AMS shares the parser (duplicate tags, `l=` refused)
  but not DKIM policy (its `i=` is the instance) — check #367's
  `arc_chain.rs` against that split.
- Risk (verify_at migration): `verify()` refuses `t=`/`x=` with
  `TemporalTagRequiresClock` (crate owns no clock); callers accepting
  temporal signatures must migrate to `verify_at(..., now)`
  (300s skew on `t=`). Fail-closed until they do — grep all callers
  on the stacked branch before pushing; a silent break of legitimate
  temporal signatures is the expected failure mode, by design.
- Re-proof owed: dkim suite 53/53 + #367 fuzz seeds still parse.

## 3. PDF 14 → #368 (core) — CLEANEST port, one interaction check

- Fixed file: `vendor/rout-core-suite/src/pdfsign.rs` (537 lines,
  sha256 `fa6aecb9…7fb`), vendored from #361 head `833a7781` — which
  is exactly #368's base. #368 head `pdfsign.rs` is still the
  unfixed 351-line original (sha256 `4c81d86f…6f96`); #368 did not
  touch it. Raw diff fixed-vs-head: ~206 diff lines, all the fix.
- Destination: `crates/rout-core-suite/src/pdfsign.rs` on #368 —
  whole-file replace is safe *for this file* (no divergence), plus
  its unit tests. New `Error::ActiveContent` variant: check
  exhaustive matches on the error enum in #368's new
  pdfxref/pdfdiff/cms code compile against it.
- Risk (lexical scan): `#xx`-decoded name-token scan is lexical —
  false-positives on name-shaped text in content streams (fails
  closed), blind inside compressed streams (hence `/ObjStm`
  rejected outright), any DocMDP rejected until P=1 parsing exists.
  #368 now has a real xref parser (`pdfxref.rs`, 2132 lines): the
  structural gate should eventually run on parsed objects, not
  bytes; until then keep lexical gate AND parser, do not let the
  parser's existence retire the active-content rejection.
- Re-proof owed: pdf suite 44/44 + #368 `tests/property.rs` green.

## 4. Cookie 10 → #369 (policy) — NO DESTINATION EXISTS ⚠

- Fixed file: `vendor/rout-policy-browser/src/browser.rs` (405 lines,
  sha256 `3fad5ce6…b27`), vendored from the 48h-bundle WP4
  policy/browser crate, which has no PR.
- #369 is `crates/rout-policy-v2/` (hybrid Ed25519+ML-DSA-65 policy,
  COSE, checkpoint) + `formal/rout-policy/`. It contains no
  `check_set_cookie`, no browser module, no cookie code. Pushing the
  cookie fix "to #369" would mean adding a browser/cookie module to
  a policy-signing crate — a scope/trust-boundary decision, not a port.
- Options for parent/Jona: (a) new stacked Draft PR carrying
  `rout-policy-browser` crate (browser.rs + policy.rs + lib.rs +
  Cargo.toml from vendor, with the fix) — cleanest boundary;
  (b) add `browser.rs` module to rout-policy-v2 in #369 — mixes
  cookie armour into the policy TCB, not recommended;
  (c) park cookie fix with WP4 until rout-admin/rout-os crate exists.
- Fix content when ported: control bytes/CRLF rejected anywhere,
  strict token name + cookie-octet value, duplicate attributes
  rejected, any `Domain` rejected (tossing), session cookies must
  carry exact-case `__Host-`/`__Secure-`, unknown attributes rejected.
  Stricter than RFC by design; non-session preference cookies without
  Domain still pass.
- Re-proof owed: cookie suite 41/41 in whichever crate lands it.

## Cross-cutting port rules

- One fix per PR/commit; re-run the matching corpus suite against the
  ported engine (not the vendored copy) before claiming closure.
- When an engine PR lands, delete its `vendor/` copy here and point
  the harness path-dep at `crates/…`; corpus unchanged.
- `fake-dkim-rsa-test-key.pem` is a labelled throwaway fixture
  (README "Fake material"); secret-scan of the whole bundle
  (excl. target/dist/binaries) found exactly that one private-key
  hit and no tokens/keys/passwords. Gitleaks in CI needs an explicit
  allowlist entry for that path or it will (correctly) flag it.
