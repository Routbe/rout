# Track E — enclave + audit + AVIF · ROUT / Delplanche

Isolated Draft, production gen59 frozen, no merge/live, hardware_claim=false.

- `HANDLEIDING-ENCLAVE-LEG2.md` — 1-page owner manual (WebAuthn + TPM).
- `web/enclave-sign.html` — static browser signing page (CSP default-src 'none').
- `THREAT-MODEL-INVARIANT-MAP.md` + `invariant-map.json` — 16 claims mapped
  to Kani/TLA/seccomp/fuzz/CI-test evidence, machine-checked in CI.
- `sbom/sbom-{rust,wasm,web}.cdx.json` — CycloneDX 1.5, regenerated in CI.
- `seccomp-profile.json`, `tla/EnclaveLeg.tla`, `assets/rout-mark-1024.png`
  (AVIF generated + verified in CI, uploaded as artifact).
- Code: `crates/rout-enclave-leg2`, scripts: `scripts/track-e/`,
  workflow: `.github/workflows/rout-track-e-enclave-audit-avif.yml`.
