# Hermetic builds, external witness, runtime attestation gate

Status: **implemented and CI-proven as far as CI can prove it; nothing
deployed.** No witness host, witness key, log serving layer or node
policy exists yet. Those are operator actions (see
`infra/witness/README.md`); this PR deliberately fakes none of them.

## 1. Hermetic networkless build

The assurance workflow (#96) already builds the production image twice
bit-identically, but with network: `--pull` and `bun install` inside
the Dockerfile. This adds the hermetic split:

- **Vendor phase** (`scripts/hermetic-vendor.sh`, network allowed):
  fetches every external input once and verifies it against hash pins
  — Bun base images by digest, `bun.lock`/`package.json` by sha256,
  OpenTofu and Cosign binaries by sha256
  (`infra/attestation/toolchain.json`), OpenTofu providers by the
  `.terraform.lock.hcl` h1/zh hashes via `tofu providers mirror`.
  `node_modules` is produced by `bun install --frozen-lockfile
  --ignore-scripts` inside the digest-pinned Bun image and tarred
  deterministically. Output: vendor directory + `manifest.json`
  hashing every vendored file and source pin.
- **Build phase** (`scripts/hermetic-build.sh`, networkless): verifies
  the manifest file-by-file, loads the base images and checks their
  image IDs against the pinned digests, proves the network is off
  with a probe that must fail inside a `--network none` container,
  then builds `Dockerfile.hermetic` twice with
  `docker buildx build --network=none --no-cache` (no pull, no
  install, no DNS in any RUN step) and requires bit-identical OCI
  tars (`cmp`, same `SOURCE_DATE_EPOCH`/rewrite-timestamp discipline
  as #96). It also runs `tofu init/validate/test` offline from the
  vendored provider mirror in a `--network none` container, so
  provider hash pins are exercised without registry contact.

Target architecture is exact: `linux/amd64` (the Swiss nodes'
x86_64 flavors) is pinned in `toolchain.json`; the vendor phase pulls
bases for that platform and refuses any other architecture, the build
phase asserts the OCI image config is `linux/amd64`, and the result
manifest records `targetPlatform`. Mirrored inputs, Cosign and SBOM
are hard CI gates, not reports: the hermetic job generates a
CycloneDX SBOM of the exact loaded digest (component-count floor),
binds its sha256 into the result manifest, and signs + verifies that
manifest with the vendored hash-pinned Cosign binary (tamper negative
mandatory; release signing itself stays keyless on main, #96). The
offline phase also runs the OpenTofu pre-apply gate
(`scripts/tofu-preapply-gate.sh`): `fmt -check`, `validate`, `test`,
provider-schema assertions and `tflint` (hash-pinned binary), with
`dual_stack_mode` required to be exactly `own-edge` — Octavia is
refused before any apply.

Honesty bound: a GitHub-hosted runner still has a network for checkout
and artifact download. The proof is that every build container runs
with `network=none` and the probe fails; on a self-hosted builder the
same script runs on a host with no route at all. The two phases are
separate CI jobs so the build job never runs the fetch code.

## 2. External witness cosigner (anti-split-view)

`scripts/tlog-witness.ts` serves C2SP `tlog-witness` add-checkpoint
over the #97 engine. It is designed to run **outside Infomaniak**
(different provider/account/jurisdiction, own-edge dual-stack A+AAAA,
no Octavia) so the party that could serve the Swiss nodes a split
view cannot also cosign it. Invariants: consistency-checked cosigning
only, atomic persist-before-respond, poison-on-persistence-failure,
restart restores state, rollback/same-size fork refused. Key
provisioning is an operator ceremony documented in
`infra/witness/README.md`; no key material is in this repo and the
server refuses to start without a 0600 seed file. Target quorum
2-of-3; code floor is 1 with duplicate-key rejection.

## 3. Runtime attestation gate (systemd)

`deploy/systemd/rout-app.service` runs
`scripts/attestation-gate.ts` as `ExecStartPre`. The node refuses to
start the container unless **both** hold, verified live:

1. **Cosign**: `cosign verify` (hash-pinned binary,
   `infra/attestation/toolchain.json`) over the exact
   `image@sha256:<digest>` with the exact pinned certificate identity
   and OIDC issuer (patterns rejected) or a pinned public key.
2. **Live tlog inclusion**: fetch the current checkpoint from the log
   serving layer over HTTPS, verify origin + log signature + witness
   quorum + cosignature freshness, verify consistency with the node's
   persisted trusted checkpoint (rollback/fork/inconsistent growth
   refuse), fetch the entry bundle and inclusion proof, and verify
   the served entry names exactly this version/digest/commit and is
   Merkle-included under the cosigned root.

Any failure — bad signature, stale or below-quorum cosignatures,
split view, entry mismatch, unreachable log/witnesses, missing cosign
binary — exits non-zero and systemd refuses the start. There is no
cached verdict and no `|| true`. The trusted checkpoint advances
atomically only after a full pass; the first checkpoint requires an
explicit `--allow-first-checkpoint` provisioning run.

Serving-layer contract the gate consumes (to be wired with the log
persistence work; the layer cannot forge, only withhold):
`GET <base>/checkpoint`, `GET <base>/proof/inclusion?index=&size=`,
`GET <base>/proof/consistency?from=&to=`,
`GET <base>/tile/entries/<bundle>` (C2SP tlog-tiles layout).

## Tests

`src/lib/transparency/attestation-gate.test.ts`: happy path, first-
checkpoint refusal, entry/digest mismatch, tampered inclusion proof,
below-quorum, stale cosignatures, attacker cosignatures, same-size
fork, rollback, growth without/with consistency proof, manifest and
policy validation (tags, quorum 0, http log, pattern identity), exact
cosign argv, cosign-failure and log-unreachable refusal, witness
cosign+persist, restart fork refusal, persistence-failure withholding
+ poisoning, unknown origin / bad log signature. TEST-ONLY keys are
derived from public strings, as in `tlog.test.ts`.

CI (`.github/workflows/hermetic-attestation.yml`): vendor job →
networkless double build + offline tofu; gate job runs the unit tests
and a real Cosign sign/verify round-trip with the hash-pinned binary
(throwaway key generated in the job, blob mode, plus a tampered-blob
negative), and static checks that the systemd units keep the gate.

## Gaps (explicit)

- No witness deployed, no keys, no log persistence/serving yet: the
  gate cannot pass in production until the ceremony in
  `infra/witness/README.md` and the serving layer land. Until then it
  correctly refuses.
- Cosign keyless signing of the image digest happens on main via
  `actions/attest-build-provenance` (#96); binding that attestation
  to a registry-pushed digest and the release manifest generation are
  release-pipeline work, not faked here.
- ML-DSA-44 cosignatures remain unimplemented (see TRANSPARENCY-LOG.md).
- Hermetic proof covers linux/amd64; arm64 vendor pins for Cosign are
  recorded, base-image arm64 digests are not yet vendored.
