# Mutation testing + Miri (Track C)

Status: Draft-only under the gen59 freeze. This workflow is not a
required check and must not become one without Jona's akkoord.
Attribution: ROUT / Delplanche.

## What runs

`.github/workflows/mutants-miri.yml` (path-filtered + manual dispatch):

| Job | Scope | Tool |
| --- | --- | --- |
| mutants rout-verify pure core | `tools/rout-verify/src/lib.rs`, `src/x509.rs`, `--no-default-features` (zero deps) | cargo-mutants 27.1.0, toolchain 1.95.0 |
| mutants rout-models | `crates/rout-models/src/lib.rs` (explorer + 4 protocol models) | cargo-mutants 27.1.0 |
| mutants rout-crypto-core pure policy | `pkce.rs`, `secret.rs`, `session.rs`, `fapi.rs`, `hash.rs` (default features = pure policy) | cargo-mutants 27.1.0 |
| miri pure parser/policy units | rout-verify pure core, rout-models, crypto-core `pkce/secret/session/fapi/hash` tests + all `mutant_killers` tests | Miri on nightly (exact nightly printed in the log) |

Killer tests live beside each crate as `tests/mutant_killers.rs`:
boundary-exact assertions (both sides of every boundary, exact error
strings/variants, exhaustive small matrices, RFC KATs) written to kill
survivors, not to raise line coverage.

## Kill rate, exactly

`tools/mutants-miri/summarize.py` parses `mutants.out/*.txt` and
prints, per scope: `caught`, `missed`, `timeout`, `unviable`,
`viable = caught + missed`, and
`kill_rate = 100 * caught / viable`.

Fail-closed rules:

- Any missed mutant fails the job and is printed by name.
- Any timeout mutant fails the job. A hang is inconclusive evidence
  about the test suite, so timeout is never counted as killed.
- Zero viable mutants fails the job: an empty scope (wrong path,
  renamed file) must never read as a pass.
- Unviable mutants (the mutation does not compile) are reported and
  excluded from the denominator, matching cargo-mutants semantics.

## Equivalent mutants

A surviving mutant is first treated as a test gap and killed with a
boundary-exact test. Only if a mutant is provably equivalent
(indistinguishable behaviour for every input, e.g. a capacity hint or
a redundant conjunct already implied by a checked invariant) may it
stay, and then it must be listed here with the mutant text, the file
and line, and the equivalence argument. `summarize.py` never silently
reclassifies a missed mutant; an equivalent-mutant exemption is a
reviewed doc change plus a `#[mutants::skip]`-style exclusion in the
workflow scope, never a lowered threshold.

Currently documented equivalent mutants: none. Any survivor in CI is
therefore a real failure until killed or documented here.

## BLOCKED: named crates that do not exist on main

The Track C assignment named `rout-activate`, TUF, POLICY,
`rout-verify` and Bech32m. On main (`e4f4c75`) only `rout-verify`
exists as a crate (`tools/rout-verify`), next to
`crates/rout-crypto-core`, `crates/rout-models` and
`crates/rout-privacy-pass`. There is no `rout-activate` crate, no TUF
crate, no POLICY crate and no Bech32m code on main; those live in
separate unmerged Drafts (ceremony/VSS share encoding, TUF root gate,
policy v2). Under the freeze this Draft does not stack on those
Drafts. The equivalents covered here are the pure policy/parser units
that do exist on main: FAPI/PKCE/session policy, hash/HKDF codecs,
the rout-verify DER/time/SAN parsers and the rout-models explorer.

When the ceremony/TUF/policy Drafts land, extend the workflow matrix
with their pure crates in the same change that lands them; do not
pre-claim their kill rates here.

## Miri scope honesty

Miri runs the pure units only. It does not cover: the `primitives` /
`backup` / `opaque-engine` features (curve/KEM arithmetic, OS entropy),
the full rout-verify CLI (rustls/ring, network), or
`crates/rout-privacy-pass` (upstream VOPRF/blind-RSA). Those exclusions
are scope statements, not passes. Miri also cannot prove
constant-time behaviour; that stays with the dudect/ctgrind gates.
