# Track D — AMD SEV-SNP attestation verifier (Draft, freeze)

ROUT / Delplanche. `crates/rout-sev-snp-verifier`, pure Rust,
`#![forbid(unsafe_code)]` in lib, bin and tests. Direct dependencies:
`p384` (ECDSA) and `sha2` only; the X.509/DER parser is hand-written in
`src/lib.rs` so the certificate path is auditable in one file and no
TLS/X.509 stack enters the TCB.

**No live hardware claim.** Production gen59/main/live are frozen; this
is an isolated Draft. There is no SEV-SNP host in the current deployment
(Infomaniak Public Cloud does not offer SEV-SNP guests), no real AMD
ARK/ASK/VCEK sample was available, and every test fixture is synthetic
(deterministic keys, test-only DER encoder in `tests/sev_snp.rs`).
`hardware_claim=false`.

## What is verified (fail-closed, offline, no clock/network in core)

1. **Chain** — ARK self-signed and **pinned** by SHA-256 of its SPKI
   (a self-signed cert that merely says "ARK" is rejected: `ArkPin`),
   ASK issued by ARK, VCEK issued by ASK; issuer/subject byte equality;
   ecdsa-with-SHA384 only; P-384 SPKI only; BasicConstraints CA roles
   (ARK/ASK CA, VCEK not CA); KeyUsage when present; distinct keys;
   validity windows against caller-supplied `now_unix`; strict DER
   (minimal lengths, no trailing bytes, no duplicate extensions,
   inner/outer signature algorithm byte-identical).
2. **Report signature** — exactly 1184 bytes, version 2–3,
   `signature_algo == 1`, ECDSA P-384/SHA-384 over the first 672 bytes,
   r/s little-endian in 72-byte fields with zero tails.
3. **Guest policy** — debug bit refused, SMT refused unless policy
   explicitly allows, VMPL ceiling.
4. **TCB** — component-wise floor on reported, committed *and* launch
   TCB; VCEK AMD TCB extensions (1.3.6.1.4.1.3704.1.3.1–4, FMC .5 when
   present) must **equal** the reported TCB, so a VCEK minted for older
   firmware cannot attest a newer-TCB report or vice versa.
5. **Measurement** — constant-time equality with policy.
6. **dm-verity binding** — `report_data` must equal
   `SHA-512("ROUT-SEV-SNP-DMVERITY-v1\0" || root_hash[32] || nonce[32])`,
   binding the attested guest to one dm-verity root hash and one caller
   nonce (replay across roots/nonces is a distinct test case).
7. **Chip id** — non-zero, and equal to the pinned chip when policy sets
   one. Reserved report areas must be zero at these versions.

Every rejection is a distinct `Error` variant; tamper tests assert the
exact gate, including reports that are *validly signed* but violate
policy (debug, SMT, VMPL, measurement, binding, TCB floor, …).

## Evidence (local, this Draft)

- `cargo test --release`: 9/9 (8 library + 1 CLI), including
  **every single-byte mutation of the 1184-byte report rejected**
  (1184 positions) and sampled cert mutations/truncations/trailing
  garbage never accepted and never panicking.
- CI workflow `.github/workflows/rout-track-d-sev-snp.yml`: fmt, clippy
  `-D warnings`, locked release tests, `forbid(unsafe_code)` grep gate,
  direct-dependency allowlist (`p384`, `sha2`).

## BLOCKED / UNVERIFIED (honest gaps)

- **Real AMD chain interop UNVERIFIED**: no ARK/ASK/VCEK sample from AMD
  KDS or SEV-SNP hardware was tested. In particular the VCEK TCB
  extension value encoding (DER INTEGER inside the OCTET STRING vs one
  raw byte — both accepted) and report `flags` bit semantics (exposed,
  not gated; a VLEK-signed report still fails the VCEK signature check)
  must be re-verified against a real sample before any production use.
- **Revocation not checked**: offline verifier; the caller must fetch
  and check the AMD KDS CRL / chain freshness out of band. A revoked
  VCEK would still verify here.
- **No VLEK, no guest-side report request code** (`/dev/sev-guest`),
  no launch-measurement computation from OVMF/kernel/initrd — the
  expected measurement is a policy input.
- **Turin/FMC** only partially modelled (extension .5 / TCB byte 2).
- Freshness depends entirely on the caller nonce being unpredictable
  and single-use; the binding proves possession at request time, not
  liveness by itself.
