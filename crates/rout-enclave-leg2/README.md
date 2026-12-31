# rout-enclave-leg2 — ROUT / Delplanche (MPL-2.0)

Owner device-enclave Leg2 verifier: WebAuthn ES256 assertion + TPM2
Quote verification, COSE_Key pinning, domain-separated expiring
challenges. Signing stays inside the owner's enclave; this crate and
CLI never accept private-key material. `hardware_claim` is fail-closed
(false until attestation chain / EK-AK activation verified out-of-band).

Docs: `docs/track-e-enclave-audit-avif/` (1-page handleiding, threat
model & invariant map, SBOM, seccomp profile, TLA+ spec, browser page).
