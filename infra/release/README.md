# Vercel-exit release engine (prepare-only)

Status: **code and CI proof ready; nothing deployed, nothing signed
with a real key, no Infomaniak/Vercel/Neon/DNS contact.** This is the
binding layer for the exit from Vercel to the own Swiss stack. The
pieces it binds already existed; what was missing was one manifest
and one canary decision that refuse every drift between them.

## Pipeline (own release/edge, no Vercel)

1. **Reproducible build.** Two clean, cache-free builds per component
   (`rout-app`, `rout-admin` as separate images) must produce the
   same linux/amd64 digest (`assurance.yml`, `containers.yml`,
   `Dockerfile.hermetic`). The manifest records both build digests;
   `release_engine.py` refuses unless they are identical and equal
   to the release digest.
2. **SBOM + SLSA.** CycloneDX SBOM per component, hashed into the
   manifest. `release_engine.py provenance` emits the SLSA
   provenance v1 (in-toto) statement: subjects are both component
   digests plus the manifest digest, builder is the pinned
   main-branch assurance workflow, materials bind the exact commit
   and both edge config hashes. `verify-provenance` refuses any
   drift. On main, attestation stays keyless (GitHub OIDC ->
   Sigstore, `actions/attest-build-provenance`); the manifest pins
   that identity/issuer and refuses a stored signing key.
3. **C2SP tlog + witness.** The manifest digest is the leaf the
   attestation gate (`scripts/attestation-gate.ts`) requires in a
   witness-cosigned checkpoint before a node starts. The manifest
   requires quorum >= 2 (2-of-3 target, `infra/witness/README.md`)
   and cosignatures at most 3600 s old. No witness is deployed yet;
   that is an Infomaniak-external provisioning step, not code.
4. **dm-verity roots.** Each component carries its own root hash in
   the manifest; app and admin sharing a root, an image, a runtime
   socket directory or a non-allowlisted secret name is refused.
   `ROUT_VAULT_KEK`/`PSP_ENCRYPTION_KEY` on admin is refused by
   name, mirroring `scripts/release-config.ts`. Database roles are
   pinned `rout_app`/`rout_admin`.
5. **Node start.** `deploy/systemd/rout-app.service` and
   `rout-admin.service` run the attestation gate as `ExecStartPre`
   (no `|| true`, no fallback), then the digest-pinned image with
   its own env file (`/run/rout-app/` vs `/run/rout-admin/`), own
   network and own Landlock/seccomp profile
   (`infra/host/kernel-sandbox/policy.json`, cross-checked by
   `infra/scripts/policy-check.py`). Each drop-in hides the other
   component's runtime and data directories.

## Blue/green canary + auto-rollback

- Envoy variant (`infra/edge/envoy.yaml`): `app_blue`/`app_green`
  and `rout_admin_blue`/`rout_admin_green` clusters (HA pair each,
  internal service mTLS, X25519MLKEM768 pinned, health checks,
  outlier ejection, circuit breakers), separate public/admin
  listeners, admin mTLS gate, zero-IP access log (no downstream
  address, no forwarding/credential headers, XFF never appended),
  admin interface on a unix socket. Caddy remains the chosen
  production edge; Envoy proves the canary mechanics in config so
  the profile is portable, and the same manifest/gates drive a
  Caddy upstream swap at deploy time.
- Weights live in filesystem RDS (`/run/rout-envoy/rds.json`)
  rendered by the release engine. Steps: 0/1/5/25/50/100% green,
  public and admin route configurations rendered together but
  never cross-naming clusters.
- Promotion is a pure function of evidence (`decide`): rout-verify
  verdict must be `pass`, compliance failures 0, green health OK,
  5xx rate <= 0.1%, p99 <= 2000 ms, at least 200 canary requests
  before leaving a step. Missing evidence is a failed gate.
- **Auto-rollback:** any failed gate flips weights straight back to
  0% green (last stable blue) with no operator input. Decide +
  render + atomic rename (tmp, fsync, rename, dir fsync) is
  measured in CI against a 1000 ms budget; Envoy filesystem xDS
  observes the rename without a restart. The Envoy reload latency
  itself is a staging measurement still owed (below).

## Privacy Pass / memory-hard PoW (zero-IP)

Hard-off, but no longer sketch-only: `crates/rout-privacy-pass`
proves real RFC 9578 issuance/redemption/replay for both token
types (VOPRF P-384 `0x0001`, blind RSA `0x0002`) with throwaway
keys in CI, next to the v3 envelope in
`src/lib/pow-wasm/privacy-pass-sketch.ts` and the live v2
memory-hard PoW. The production gate refuses issuer construction,
issuance and redemption; upstream `privacypass` is not
independently audited and no independent attester/issuer or HSM
custody exists yet (`docs/security/privacy-pass-adr.md`,
`crates/rout-privacy-pass/README.md`).

## What CI proves here

`.github/workflows/release-engine.yml` (path-filtered, read-only):
manifest validation + every separation negative, SLSA generation
and drift refusal, Cosign sign/verify/tamper-negative over the
manifest digest with the hash-pinned binary, canary promotion walk,
per-gate rollback, subsecond atomic flip, Envoy config invariants
(6 TLS contexts, clusters, RDS, unix admin, zero-IP log) and the
kernel-sandbox separation policy. Rework proofs in the same
workflow: the digest-pinned Envoy container validates the
production config (`--mode validate`, broken-config negative) and
serves live blue/green traffic through RDS flips, a killed green
fault and rollback (`infra/edge/test/run-bluegreen.sh`); the
seccomp deny set is installed as a real BPF filter and forbidden
syscalls are attempted (EPERM + SIGSYS,
`infra/host/kernel-sandbox/test/seccomp-proof.c`); dm-verity
format/verify/tamper runs on a throwaway image and loopback
device (`infra/host/dm-verity/test/verity-proof.sh`); and
`crates/rout-privacy-pass` runs its issuance/redemption/replay
tests. The required checks (Type check, Tests, Build, ...) run as
usual.

## What still waits (honest)

- **Infomaniak:** staging nodes to boot the dm-verity images, load
  the eBPF LSM, run each service under its Landlock/seccomp
  profile, measure Envoy RDS reload + canary/rollback end to end,
  and prove A/AAAA parity. Ticket/credential/quota gates in
  `docs/EXIT-CUTOVER-RUNBOOK.md` are unchanged by this PR.
- **Witnesses:** two external witness hosts + key ceremony
  (`infra/witness/README.md`) before quorum 2 is real.
- **Registry mirror:** mirrored linux/amd64 digests + Cosign/SBOM
  attestations (`supply-chain-check.py --require-mirror`) before
  any node pulls an image.
- **Envoy mirror/SBOM:** the Envoy v1.40.0 linux/amd64 digest is
  now pinned in `infra/supply-chain/pins.json` and CI validates +
  drives traffic with it, but the mirrored-registry copy and
  Cosign/SBOM attestations still gate any node pull, as for every
  image.
