# Apex wave3 proof

Stacked on wave2 (#136). Prepare-only: no merges, €0, no live
infra/DNS/Neon, #122/#125 untouched. Closes the wave2 GAP list
as far as CI can; staging-only remainder named per slice.

## 1. cargo-fuzz wiring: production Rust parsers, differential

New targets in `crates/rout-crypto-core/fuzz/` (60 s each in
the rout-crypto-core fuzz job, corpus seeds committed):

- `fuzz_cbor_attestation` — production parser-sandbox guest
  CBOR gate (`rout_parsers::parse(KIND_CBOR_ATTESTATION)`, the
  exact code shipped as WASM) vs independent strict-CBOR
  decoder + attestation-shape checker; accept/reject agree,
  accepted input re-encodes canonically byte-identical.
- `fuzz_pdf_pades` — production guest PAdES PDF gate vs
  independent profile reference, exact accept/reject parity.
  **Building it found a real bug**: `/ByteRange ] [0 10 20 30]`
  panicked on a reversed slice (WASM trap = reject in the
  host, but a fault instead of a clean `REJECT_MALFORMED`).
  Fixed in the guest with a regression test; guest WASM
  rebuilt and host SHA-256 pin updated in this PR
  (kernel-sandbox CI byte-compares the rebuild).
- `fuzz_der_differential` — production `pades_ers::der_parse`
  / `der_children` vs independent X.690 strict reference,
  exact parity + `der_tlv` re-encode identity + child tiling.
- `fuzz_dpop_differential` — production `parse_dpop_proof`
  vs independent base64url/field-extraction reference,
  implications both ways (hard-reject => production rejects;
  production accepts => identical jti/htm/iat). Full JSON
  equivalence is not claimed for escape-heavy payloads.

GAP: CMS/X.509 semantic verification (`pades_cms`,
`primitives` feature) is not fuzz-wired yet; DER structure
under it is. Guest app wiring at cutover stays staging
(parser-sandbox README).

## 2. npm per-package jurisdiction ratchet

`npm/register.json`: all 132 direct deps (package.json +
worker/package.json) classified US / EU-EEA / UK / CH / other
/ unknown with basis + exit. Baseline: US 39, unknown 81,
EU-EEA 6, other 4, UK 1, CH 1. `npm/check.py` (canary
self-test in CI) fails on unclassified/stale/version-drift
or US+unknown debt above baseline 120.

GAP: 81 unknown = unverified maintainer jurisdiction, honest
debt, not approval. Transitive deps not classified.

## 3. cargo-vet audit-debt reduction

First 4 audits (cfg-if, subtle, byteorder, base64ct;
checksum-verified full-source read, notes in audits.toml),
exemptions 142 -> 138. Plan + prioritised queue:
`supply/VET-PLAN.md`. `supply/check.py` ratchet: exemptions
only shrink, audits only grow, no audited-yet-exempted.

GAP: 138 exemptions remain, no direct crypto primitive
audited yet, audits are agent-performed (stated in `who`),
custom criteria / imported audit sets = Jona decision.

## 4. Envoy TLS/XDP staging harness prep

- `envoy-tls/`: digest-pinned Envoy, production TLS profile
  (TLS 1.3 only, X25519MLKEM768 first, wave2 HCM bounds,
  parity-asserted vs `infra/edge/envoy.yaml`) + admin mTLS
  listener shape, throwaway PKI. Asserts TLS 1.3/ALPN,
  TLS 1.2 + plaintext refused, mTLS no-cert/wrong-CA refused
  and pinned-CA accepted, header flood 431 / underscore 400
  over TLS, exact upstream hit count.
- `xdp/`: XDP ingress port-allowlist guard (TCP 443/8443,
  UDP 443, counters) attached as generic XDP on loopback in
  throwaway QEMU: 8443 passes, 18080 dropped in-kernel,
  detach restores. 

GAP: real staging still owes native-mode XDP on virtio-net
(dc4-a), IPv6 XDP parsing (pass-through here, fail-closed
is the production direction), real certs/PKI, PQ group
negotiation proof with a PQ-capable client, soak over TLS.
