# Apex wave6 proof

Stacked on wave5 (#139). Prepare-only: 0 merges, €0, no live
infra/DNS/Neon, #122/#125 untouched. Closes the wave5 GAP items
that were closable without staging hardware or a QTSP/issuer
policy decision: the chain/CRL gate is now wired into CMS
verification as an explicit opt-in profile, the build-time
cargo-vet queue head (proc-macro2/syn/cc) is audited, and npm
transitive unknown shrinks further on sourced sole-maintainer
rules.

## 1. Opt-in CMS chain profile (`pades_cms`)

`verify_hybrid_pades_cms_with_chain` + `CmsChainPolicy`: runs the
default SPKI-pinned `verify_hybrid_pades_cms` unchanged first,
then path-validates BOTH embedded signer certificates to
caller-supplied trust anchors with CRL revocation
(`verify_certificate_chain`, wave5). Empty anchor set refuses
(profile misconfiguration, never a pass); `require_crl` makes a
missing issuer CRL a refusal; supplied CRLs are always enforced.
Intermediates/CRLs are caller-supplied out of band — the hybrid
CMS embeds exactly the two signer certs, and there is no
AIA/CRL fetching. The TSA cert in each signature timestamp stays
SPKI-pinned only; its chain is not validated (GAP below).

Proof: `examples/apex_wave6_cms_chain_harness.rs` builds a real
hybrid CMS (Ed25519 + ML-DSA-65 leaves under an Ed25519
intermediate CA under a P-256 root, signed CRLs, ML-DSA-65
signature timestamps): pinning Ok, chain profile Ok (both paths
depth 3, leaf SPKI == pinned SPKI, require_crl), chain Ok
without CRLs when not required, and **8 refusals with exact
codes while pinning still passes** (revoked Ed leaf, revoked PQ
leaf, revoked intermediate, missing CRL, stale CRL, wrong
anchor, empty anchors) plus tampered digest refusing in the
pinning gate. CI runs the harness.

## 2. cargo-vet proc-macro2 / syn / cc audits

4 new audits: proc-macro2 1.0.107 (build.rs read in full: only
`$RUSTC --version` + compile probes into OUT_DIR; unsafe = one
fallback `ptr::read` + public `from_str_unchecked` contract),
syn 2.0.119 + 3.0.10 (no build.rs, no net/fs/process/env in
code; unsafe confined to buffer Cursor arithmetic + Cursor
lifetime transmutes), cc 1.14.0 (build-time compiler driver by
design: process/fs/env to spawn the caller/env-selected C
compiler, no net; unsafe in jobserver/reactor fd handling).
Method: `.crate` sha256 == Cargo.lock for all four, every
unsafe site and every Command/fs/env call site enumerated and
read in context — for syn/cc this is a systematic surface audit,
not a line-by-line read of 50k/13k lines, and the notes say so.
Exemptions **101 -> 97**, audits **41 -> 45**, ratchet
tightened, `cargo vet check --locked`: "Vetting Succeeded (45
fully audited, 97 exempted)".

## 3. npm unknown reduction

37 new exact sole-maintainer rules (npm registry maintainer +
self-reported GitHub location checked 2026-12-16; pi0 NL x6
same basis as direct nitro, wooorm NL x3, ljharb US x7,
TooTallNate US x3, niklasvh SG x3, thekashey Sydney x2, plus
astring/balanced-match/electron-to-chromium/embla/fast-equals
EU, expect-type/fetchdts UK, format CA, …). Transitive unknown
**401 -> 364** (EU-EEA 136 -> 150, US 225 -> 239, UK 34 -> 36,
other 30 -> 37). Direct unchanged (33 unknown). Mixed-location
orgs (@rollup, @babel, @peculiar, @typescript-eslint,
@floating-ui, fontsource, noble/scure, better-auth, …) stay
unknown, not guessed.

## GAP (zero theatre)

- CMS chain profile is opt-in and not the default trust model;
  no caller in the app selects it yet (needs QTSP/issuer policy
  decision). TSA chain not validated (pinned only).
  Intermediates/CRLs out-of-band only; no AIA/CRL fetching, no
  OCSP, delta/indirect CRL and RSA/P-384/P-521 issuers refuse,
  name constraints/policy refuse via unknown-critical.
- cargo-vet: 97 exemptions remain; big primitives
  (ed25519-dalek, fips204, ml-kem, opaque-ke, p256, cms,
  x509-cert, der) still unaudited; syn/cc audits are systematic
  surface audits, not full line reads; agent audits,
  criteria/import decision open.
- npm: 33 direct + 364 transitive unknown remain;
  multi-maintainer/mixed-location orgs not guessed;
  self-reported locations can be stale.
- Fuzz coverage corpus not committed; CI re-derives from seeds.
  No new fuzz target for the CMS-chain composition (both halves
  fuzzed separately: fuzz_cms_x509_semantic,
  fuzz_x509_chain_crl).
- Vercel status red on all PRs (external billing signal).
