# Block2 red-team fix round — report (2026-12-30)

Local copy only. 0 live, 0 merges, 0 GitHub push, PQ PRs
#339/#343/#345-#354 untouched, originals untouched.

## Counts (real engines, same corpus)

Corpus `src/corpus.rs` is byte-identical to the Tier-S original
(`diff -q` clean); only engine code + pins changed.

| suite | before | after |
|---|---|---|
| smtp | 51/51 | 51/51 |
| mime | 20/20 | 20/20 |
| firewall | 5/5 | 5/5 |
| dkim | 38/53 | 53/53 |
| spf (harness evaluator) | 41/41 | 41/41 |
| mxss | 76/76 | 76/76 |
| css | 31/31 | 31/31 |
| pdf | 30/44 | 44/44 |
| policy | 32/32 | 32/32 |
| cookie | 31/41 | 41/41 |
| ssrf | 53/72 | 72/72 |
| **TOTAL** | **408/466 (58 FAIL)** | **466/466 (0 FAIL)** |

Per finding class: SSRF 19->0, DKIM 15->0, PDF 14->0, cookie 10->0.
`KNOWN_FAILURES` in `src/lib.rs` is now empty; the gate asserts
zero failures. (The original README table said cookie 17/27,
which did not sum to 408; measured baseline is 31/41.)

## Changed files (vs Tier-S original)

- `vendor/rout-post-engine/src/url.rs` — SSRF non-public host
  rejection (all IP spellings + IPv6 embeddings), wrapper
  fail-closed, decoded-tail scheme check, unit tests.
- `vendor/rout-mail-engine/src/dkim.rs` — tag parse strictness,
  verify tag policy, oversigning counts, `verify_at(now)`,
  signer refusals, unit tests.
- `vendor/rout-core-suite/src/pdfsign.rs` — `#xx` name scan,
  active-content rejection (`Error::ActiveContent`), encoded
  ByteRange counting, trailing-NUL rejection, unit tests.
- `vendor/rout-policy-browser/src/browser.rs` — strict
  `check_set_cookie`, unit tests.
- `src/lib.rs` — pins emptied. `README.md`, `mutations.py`
  (anchors updated + 11 new mutations), `vendor/PROVENANCE.md`,
  `vendor/MANIFEST.sha256` regenerated.

## Commands / results

```
cargo run --offline -- --strict   # TOTAL: PASS 466/466, exit 0
cargo test --offline              # corpus_gate ok
cargo test --offline --workspace  # 67 passed, 0 failed, 1 ignored
cargo clippy --offline --workspace --all-targets  # no new warnings in patched code
PATH=$HOME/.cargo/bin:$PATH python3 mutations.py  # killed 41/41, survived 0, errored 0
```

(cargo is at `~/.cargo/bin`, not on the default PATH.)

## Remaining blockers / honest limits

1. **Porting owed**: fixes live only in this vendored copy.
   Upstream Draft PRs #359 (post), #361 (core), #362 (mail) and
   the WP4 policy/browser bundle are unchanged; each fix must be
   ported to its own PR and re-proven there. No push was made.
2. **DKIM temporal tags**: `verify()` now refuses `t=`/`x=`
   (`TemporalTagRequiresClock`); callers accepting temporal
   signatures must migrate to `verify_at(..., now)`. Fail-closed
   until they do.
3. **PDF scan is lexical**: false-positives on name-shaped text
   in content streams (fails closed); cannot see inside
   compressed streams (`/ObjStm` rejected outright for that
   reason). Any DocMDP rejected until P=1 parsing exists.
   Signed Annots/AcroForm still allowed+flagged as before.
4. **SSRF DNS rebinding** not decidable in a no-DNS crate; a
   server-side fetcher must re-check resolved addresses.
5. **Cookie policy is stricter than RFC**: any `Domain`
   attribute, unknown attributes, quoted/space values and plain
   session-named cookies are rejected. Non-session preference
   cookies without Domain still pass.
6. SPF suite remains the harness evaluator, not an engine
   (unchanged from Tier-S; labelled as such).
