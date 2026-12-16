# Apex wave5 proof

Stacked on wave4 (#138). Prepare-only: 0 merges, €0, no live
infra/DNS/Neon, #122/#125 untouched. Closes the wave4 GAP items
that were closable without staging hardware: direct crypto/build
cargo-vet audits, npm unknown reduction (direct + transitive),
and a real X.509 chain + CRL revocation gate with a negative
harness and fuzz target.

## 1. X.509 chain + CRL revocation (`pades_cms`)

`verify_certificate_chain` is strict RFC 5280 path validation to
a caller-supplied trust anchor plus CRL revocation, in the
in-profile algorithms (Ed25519, ML-DSA-65, P-256 ECDSA; RSA /
P-384 / P-521 issuers fail closed). `parse_certificate` now also
extracts subject, TBS, signature, basicConstraints, keyUsage and
unknown critical extensions, and refuses tbs/outer signature
algorithm mismatch. Fail-closed beyond the RFC minimum: unknown
critical extensions refuse (incl. nameConstraints, which is not
implemented and therefore refuses instead of being ignored), CA
certificates must carry basicConstraints cA=TRUE, keyUsage must
permit the use (digitalSignature leaf, keyCertSign issuer,
cRLSign CRL issuer), pathLenConstraint is enforced, CRLs must
carry nextUpdate and be fresh, delta/indirect CRLs refuse, and
with `require_crl` a missing CRL is a refusal, never a pass.
This is an opt-in second gate next to SPKI pinning; the CMS
verify paths are unchanged. The `parse_certificate` extension
parsing changes the rout-crypto WASM bytes, so the module is
rebuilt and repinned (sha384 `1f8d8379…`, committed module +
base64 + pin via `wasm/rout-crypto/build.sh`).

Proof: `examples/apex_wave5_chain_harness.rs` builds a real
cross-algorithm path (P-256 root CA -> Ed25519 intermediate CA ->
ML-DSA-65 leaf) plus signed CRLs: valid path verifies (also
without CRLs when not required), 14 negative cases refuse with
exact error codes (revoked leaf/intermediate, stale/missing/
wrong-key/delta CRL, tampered signature, expired leaf, non-CA
intermediate, keyUsage without keyCertSign, pathLen exceeded,
unknown critical extension, CA leaf, wrong anchor). CI runs the
harness and byte-compares the fuzz seed it generates.
`fuzz_x509_chain_crl` (180 s CI) mutates the length-prefixed
leaf/intermediate/anchor/CRL bundle and asserts revocation/CA/
validity invariants on every Ok. Local: 351,897 runs/61 s, 0
crash.

## 2. cargo-vet direct crypto/build audits

20 new audits: zeroize + zeroize_derive, sha2 x2, sha3 x3,
keccak 0.1.6, shake, sponge-cursor, ed25519, signature x2,
hmac x2, hkdf, universal-hash, kem, quote, unicode-ident
(`.crate` sha256 == Cargo.lock, full src read, unsafe/build
surface in notes; quote build.rs runs only `$RUSTC --version`).
Exemptions 121 -> 101, audits 21 -> 41, ratchet tightened,
`cargo vet check --locked`: "Vetting Succeeded (41 fully
audited, 101 exempted)".

## 3. npm unknown reduction

Direct: 4 sole-maintainer/org-steward reclassifications with
per-entry source (nitro EU-EEA via pi0 NL; qrcode.react,
troika-three-text, z3-solver US). Unknown 37 -> 33, US+unknown
95 -> 94, EU-EEA 26 -> 27.
Transitive: 43 new rules (11 scope: @emnapi, @humanfs,
@humanwhocodes, @use-gesture, @adobe, @date-fns, @dimforge,
@standard-schema, @tybys, @hexagon, @monogrid; 32 exact
sole-maintainer/org-steward), unknown 450 -> 401 (EU-EEA
115 -> 136, US 206 -> 225, UK 33 -> 34, other 22 -> 30).
Method unchanged: maintainer self-reported GitHub location
checked 2026-12-16 via GitHub API, package->maintainer via npm
registry; mixed-location orgs stay unknown.

## GAP (zero theatre)

- Chain/CRL: opt-in gate, not yet wired into CMS verify (SPKI
  pinning remains the CMS trust model); name constraints and
  policy processing refuse via unknown-critical instead of
  being evaluated; OCSP, delta/indirect CRL, RSA/P-384/P-521
  issuers out of profile; anchor revocation not checked (caller
  pins the anchor set); no AIA/CRL fetching (caller supplies).
- cargo-vet: 101 exemptions remain; big primitives
  (ed25519-dalek, fips204, ml-kem, opaque-ke, p256, cms,
  x509-cert, der) and proc-macro2/syn/cc still unaudited;
  audits agent-performed, criteria/import decision open.
- npm: 33 direct + 401 transitive unknown remain;
  multi-maintainer/mixed-location orgs (fontsource, noble/scure,
  better-auth, prettier, typescript-eslint, react-three,
  simple-icons, recharts, @rollup, @babel, @peculiar,
  @floating-ui) not guessed; self-reported locations can be
  stale (basis says so per entry).
- Fuzz coverage corpus not committed; CI re-derives from seeds.
- Vercel status red on all PRs (external billing signal).
