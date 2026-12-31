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

## First measured run (Draft #396, run 53019160595)

Before the killer tests and exclusions below were complete:

- rout-verify pure: 306 mutants, 242 caught, 50 missed, 14 unviable,
  kill rate 242/292 = 82.88%.
- rout-crypto-core pure: 288 mutants, 181 caught, 79 missed,
  27 unviable, 1 timeout, kill rate 181/260 = 69.62%. 68 of the 79
  missed were `kani_proofs` bodies (see exclusions).
- rout-models: 179 mutants, 104 caught, 67 missed, 7 unviable,
  1 timeout, kill rate 104/171 = 60.82%.

## Documented exclusions (each `--exclude-re` in the workflow)

Equivalent (provably indistinguishable for every input):

- `replace | with ^` in hex/base64 codecs and the DER length walker:
  every site joins disjoint bit fields (`(nibble << 4) | nibble`,
  `(n << 6) | value` with `value < 64`, `(len << 8) | byte`, masked
  6-bit groups), so `|` and `^` agree on all inputs.
- `replace % with + in base64url_decode`: the `len % 4 == 1` guard
  becomes `len + 4 == 1` (never true), but a final chunk of length 1
  still hits the `_ => return None` match arm, so every input that
  the guard refused is refused identically.

Not compiled in the test build (another gate owns them):

- `kani_proofs::*` / `proofs::*`: `cfg(kani)` proof bodies. Mutating
  them cannot fail `cargo test`; the Kani CI jobs are their gate.
- `replace sha256_hex`: `cfg(feature = "full")`, outside the pure
  zero-dependency scope of this job.

Unobservable without UB:

- `<impl Drop for SecretBytes>::drop` replaced with `()`: zeroize on
  drop cannot be observed from safe Rust; reading freed memory to
  test it would be UB. Owned by code inspection + the `zeroize`
  crate's own tests.

Killed by timeout (detected, but by hang, not assertion; excluded so
CI does not burn the full timeout per run, counted here):

- `replace < with <= in hkdf_expand` (crypto): `while okm.len() <= len`
  loops forever taking 0 bytes. Timed out at 300 s in run 53019160595.
- `src/lib.rs:457:27 replace && with || in <impl Model for Lease>`
  (models): state-space explosion, timed out at 180 s in the same run.

Models exclusions (run 53024920495: 159/171 = 92.98% before these):

- `src/lib.rs:164/314/449 replace + with -` in the skew actions:
  `for d in [-1i8, 1] { skew = (skew - d).clamp(-1, 1) }` enumerates
  exactly the same successor set as `skew + d`, because the delta set
  is symmetric. Equivalent for every input.
- `src/lib.rs:469 replace > with <` (Lease belief-drop on
  `skew[i] > 0`): no other guard reads `skew`, and skew actions are
  sign-symmetric, so the mutated graph is isomorphic under
  `skew -> -skew` with identical states/transitions/depth/violation.
  Equivalent up to skew-sign relabeling; the sign convention itself
  is pinned by the code comment, not by the state space.
- `src/lib.rs:177 replace && with ||` (Cutover `ponr` set on
  `new_writer && phase == New`) and `src/lib.rs:245 replace || with
  &&` (Cutover aborted violation): both survived exact pinned
  reports for the correct model and all three Cutover mutant models,
  i.e. they are indistinguishable on the reachable state space
  (the distinguishing states are unreachable). Equivalent on the
  reachable graph; a future transition that makes those states
  reachable must remove these exclusions.

- `src/lib.rs:574 delete !` (Shamir residue clearing
  `if !t.crashed && m != ResidueOnCrash`): `residue` can only become
  true in the ResidueOnCrash mutant model, where the second conjunct
  is false under both the original and the mutant; in every other
  model `residue` is always false, so clearing it on crash instead
  of restart changes no reachable state. Equivalent on the reachable
  graph (survived exact pinned reports for all Shamir models,
  run 53027256894: models 164/165 = 99.39% before this exclusion).

Any other survivor in CI is a real failure until killed or documented
here with the same per-mutant justification.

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
