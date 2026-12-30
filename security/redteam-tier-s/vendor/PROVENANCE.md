# Vendor path copies — provenance (ROUT / Delplanche)

Byte copies of the real Draft engines, vendored so this harness builds
standalone on a main-based branch (the engines are not merged at gen59).
Not reference validators: the corpus calls these crates' public APIs.

| Copy | Source | Licence in its Cargo.toml |
|---|---|---|
| `rout-mail-engine/` | Draft PR #362 (Track 1 mail engine), src + Cargo.toml | AGPL-3.0-only |
| `rout-post-engine/` | Draft PR #359 (Track 2 post engine), head 937dd7ff7a33ed273acd7d5a6ab3b1841f0844da, src + Cargo.toml | MPL-2.0 |
| `rout-core-suite/` | Draft PR #361 (Track 3 core suite), head 833a778182a44c9008782a882e6ae1ac40b824ad, src + Cargo.toml | MPL-2.0 |
| `rout-policy-browser/` | 48h bundle WP4 policy/browser (no PR), src + Cargo.toml | MPL-2.0 |

Only `src/` + `Cargo.toml` are copied (no tests/fuzz/target). Edits are Cargo.toml-only, no source file is modified: (1) the empty `[workspace]` table in rout-post-engine is commented out so the harness can be the workspace root; (2) rout-core-suite's optional `primitives`/`quota-blind` dependencies (incl. rsa 0.10.0-rc.18, which cannot co-resolve with the mail engine's rsa =0.10.0) and its proptest dev-dep are stripped — the harness uses default features only (pdfsign/shamir/gf256/encoding), and the feature-gated modules stay uncompiled exactly as in a default build of #361. When the
engine PRs land, delete `vendor/` and point the path dependencies at
`crates/…`; the corpus is unchanged. `MANIFEST.sha256` pins every file.
