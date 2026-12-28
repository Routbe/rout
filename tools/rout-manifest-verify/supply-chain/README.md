# Supply-chain vet store

Tier 0 norm (owner decision 2026-12-27): every Tier 0 crate
version in `../Cargo.lock` has a first-party audit in
`audits.toml` -- either a systematic audit written for this crate
(who: night wave1 Block C) or an earlier Routbe wave audit copied
verbatim with its original who/notes. Tier 0 unaudited exemptions
= 0, enforced in CI by `../ci/check-vet-tier0.py` (canonical
Tier 0 set read from `infra/apex-wave2/supply/check.py`, never
duplicated) plus `cargo vet check --locked`.

Tier 1 crates without an audit remain exemptions in
`config.toml`: monotone ratchet, growth only with explicit owner
akkoord, `cargo deny` required (see `../deny.toml`).

Audit notes are scoped as written: several platform crates
(windows-*, wasi, mach2) are audited as cfg'd out of the
x86_64-unknown-linux-musl build. A target or feature change
reopens those audits. An audit is not a formal proof; the
largest named TCB items remain ring (C/asm, rout-fetch only),
rustls/webpki, curve25519-dalek, and the syscall wrapper crates
(rustix, seccompiler in rout-activate only). The JSON parser
(serde_json/zmij) left the graph with the schema-3 binary frame
(wave2 Task B); its audits were removed with it.
