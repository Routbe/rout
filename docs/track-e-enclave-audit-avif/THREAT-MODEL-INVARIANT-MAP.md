# Threat Model & Invariant Map — Track E enclave+audit+AVIF · ROUT / Delplanche

Scope: owner device-enclave Leg2 verifier (`crates/rout-enclave-leg2`),
browser signing page, SBOM generation, AVIF generation. Production gen59
frozen; this is an isolated Draft, no merge/live. `hardware_claim=false`
everywhere until an attestation chain / EK-AK credential activation is
verified out-of-band by the owner.

## Assets & trust boundaries
- **Private key**: inside owner enclave only (WebAuthn platform
  authenticator / TPM AK). Never in this repo, CLI, browser page or CI.
- **Challenge**: coordinator-issued, domain-separated, <=600 s, single use.
- **Pinned public material**: credential-id + COSE/SEC1 key, AK public key,
  expected PCR values. Substitution here is total compromise, so pinning
  happens at registration ceremony, never TOFU at verify time.
- **Verifier host**: untrusted for confidentiality (holds no secrets),
  trusted only to report verdicts; seccomp + no-network limit blast radius.
- **CI**: builds/verifies, holds no owner key, can never produce a Leg2
  signature. A green CI is not a genesis.

## Adversaries
Phishing origin, cloned authenticator, replayed assertion/quote, fake TPM,
boot-state liar (PCR omission), algorithm-confusion key substitution,
parser DoS, compromised verifier, supply-chain substitution, media
substitution, and theatre labelling (claiming hardware without proof).

## Threat -> invariant
| ID | Threat | Invariant |
|---|---|---|
| E-01 | coordinator/substituted digest | Challenge is domain-separated and binds purpose+digest+nonce+expiry; replay across purpose/digest fails |
| E-02 | stale/replayed ceremony | Challenge TTL <=600s and expired challenges are rejected |
| E-03 | stolen unlocked device / silent signing | WebAuthn assertion requires UP and UV flags |
| E-04 | phishing origin / credential substitution | rpIdHash, origin allowlist, crossOrigin=false and pinned credential are enforced |
| E-05 | cloned authenticator | signCount must strictly increase (clone detection) |
| E-06 | forged assertion | ES256 signature over authenticatorData||SHA256(clientDataJSON) verifies; tamper fails |
| E-07 | algorithm confusion (EdDSA/RSA substitution) | COSE key pinning accepts only ES256/P-256 EC2 keys on-curve |
| E-08 | fake TPM / replayed quote | TPM quote magic/type/extraData/clock-safe are enforced |
| E-09 | boot-state lying / PCR omission | PCR digest is recomputed from supplied values and required PCRs must be selected |
| E-10 | theatre labelling | hardware_claim is fail-closed: fmt=none or unverified chain or no UV never claims hardware |
| E-11 | DoS / parser differential | Parsers never panic on arbitrary bytes (bounded lengths, no trailing bytes) |
| E-12 | compromised verifier exfiltrating | Verifier seccomp profile defaults to EPERM with file/stdout allowlist only (no socket/connect/ptrace/mount; no execve in production profile, CI loader permits execve once to start the fixed binary and strace proves the verifier itself never execs or opens sockets) |
| E-13 | double-spend of one ceremony | Challenge lifecycle: issued -> signed -> verified -> consumed, never verified twice |
| E-14 | supply-chain blind spot | CycloneDX SBOM covers Rust deps, WASM artifact and web files with SHA-256 hashes |
| E-15 | corrupt/substituted media | AVIF assets are generated in CI, decode-verified, truncated input rejected |
| E-16 | key exfiltration via tooling | CLI refuses private-key material at the door; signing stays in the enclave |

## Invariant -> evidence map (machine-checked)
`invariant-map.json` is the source of truth; `scripts/track-e/check-invariant-map.py`
fails CI if any claim's evidence path/needle disappears. Kinds: `kani`
(model-checked harness), `tla` (TLC-checked spec), `seccomp` (profile +
enforced run in CI), `fuzz` (libFuzzer target, 60 s in CI), `ci-test`
(real signature/wire test in CI).

| ID | Claim | Evidence kind | Evidence |
|---|---|---|---|
| E-01 | Challenge is domain-separated and binds purpose+digest+nonce+expiry; replay across purpose/digest fails | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`challenge_binding_and_window`) |
| E-02 | Challenge TTL <=600s and expired challenges are rejected | kani | `crates/rout-enclave-leg2/src/lib.rs` (`challenge_window_never_accepts_expired_or_long_ttl`) |
| E-03 | WebAuthn assertion requires UP and UV flags | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`webauthn_negatives_fail_closed`) |
| E-04 | rpIdHash, origin allowlist, crossOrigin=false and pinned credential are enforced | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`RpIdMismatch`) |
| E-05 | signCount must strictly increase (clone detection) | kani | `crates/rout-enclave-leg2/src/lib.rs` (`sign_count_never_accepts_rollback`) |
| E-06 | ES256 signature over authenticatorData||SHA256(clientDataJSON) verifies; tamper fails | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`webauthn_happy_path_uv_and_counter`) |
| E-07 | COSE key pinning accepts only ES256/P-256 EC2 keys on-curve | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`cose_es256_roundtrip_and_rejects`) |
| E-08 | TPM quote magic/type/extraData/clock-safe are enforced | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`tpm_quote_happy_and_negatives`) |
| E-09 | PCR digest is recomputed from supplied values and required PCRs must be selected | ci-test | `crates/rout-enclave-leg2/tests/enclave.rs` (`TpmPcrDigestMismatch`) |
| E-10 | hardware_claim is fail-closed: fmt=none or unverified chain or no UV never claims hardware | kani | `crates/rout-enclave-leg2/src/lib.rs` (`hardware_claim_requires_verified_chain`) |
| E-11 | Parsers never panic on arbitrary bytes (bounded lengths, no trailing bytes) | fuzz | `crates/rout-enclave-leg2/fuzz/fuzz_targets/parse_parsers.rs` (`parse_anything_no_panic`) |
| E-12 | Verifier seccomp profile defaults to EPERM with file/stdout allowlist only (no socket/connect/ptrace/mount; no execve in production profile, CI loader permits execve once to start the fixed binary and strace proves the verifier itself never execs or opens sockets) | seccomp | `docs/track-e-enclave-audit-avif/seccomp-profile.json` (`defaultAction`) |
| E-13 | Challenge lifecycle: issued -> signed -> verified -> consumed, never verified twice | tla | `docs/track-e-enclave-audit-avif/tla/EnclaveLeg.tla` (`NoDoubleVerify`) |
| E-14 | CycloneDX SBOM covers Rust deps, WASM artifact and web files with SHA-256 hashes | ci-test | `scripts/track-e/generate-sbom.py` (`CycloneDX`) |
| E-15 | AVIF assets are generated in CI, decode-verified, truncated input rejected | ci-test | `scripts/track-e/avif-generate.sh` (`ftypavif`) |
| E-16 | CLI refuses private-key material at the door; signing stays in the enclave | ci-test | `crates/rout-enclave-leg2/src/main.rs` (`never accepts private-key material`) |

## Honest limits (NOT proven here)
- Attestation certificate chains (packed/tpm x5c, EK cert) not validated:
  `hardware_claim` therefore always false from this tooling.
- RSA AK quotes rejected; ECC AK only. ED authenticator extensions rejected.
- Real owner device ceremony is OWNER-ONLY and has not happened in CI;
  CI uses RFC 6979 test scalar + synthetic wire formats, labelled as such.
- Seccomp profile is enforced in CI via libseccomp loader; production
  systemd enforcement is a deploy step, not claimed here.
