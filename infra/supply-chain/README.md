# Supply chain: exact linux/amd64 digests, mirrored registry, Cosign, SBOM

Binding record for the Swiss nodes (Infomaniak Public Cloud, Geneva,
region `dc4-a`), added 2026-12-14. **Nothing here is applied** and no
registry was created or pushed to; this directory makes the future
deploy/apply path fail closed until every gate below is really met.

## Target architecture, stated once

The nodes are `linux/amd64` (`x86_64`): Debian 12 image
`a86e7c97-8a0e-4f5b-847c-9b78f9f4b8f2`, flavors
`a2-ram4-disk20-perf1` (edge/admin), `a4-ram8-disk50-perf1` (data),
`a1-ram2-disk20-perf1` (witness). There is no arm64 variant of this
stack and no multi-arch ambiguity: every image pin in `pins.json` is
the **linux/amd64 manifest digest**, with the multi-arch index digest
recorded alongside only as provenance. A pin that silently resolves
through an index to whatever architecture a builder happens to be is
exactly what this forbids. Dockerfiles pin that amd64 manifest
digest directly (a `FROM --platform` flag on top would make buildx
export a manifest list), compose states `platform: linux/amd64`
per service, and the containers workflow builds on a pinned
`ubuntu-24.04` (amd64) runner and asserts the built image really is
`linux/amd64` before the SBOM/cosign gate passes.

## No floating tags

`pins.json` pins, by amd64 manifest digest: Bun 1.3.3 (build, slim
runtime, debian worker), Caddy 2.10.2-alpine, PostgreSQL 18.1-alpine
and 18.1, Valkey 8.1.4-alpine — plus the linux/amd64 binaries CI
installs (OpenTofu 1.10.6, tflint 0.59.1, Caddy 2.10.2, Cosign 3.1.6)
with their SHA-256/SHA-512 checksums. `infra/scripts/supply-chain-check.py`
cross-checks every consumer (Dockerfiles, compose, PG18 workflow, CI
tool installs) against the pin file and fails on drift, on a tag-only
reference, or on an index digest used in place of the amd64 manifest.
Updating a digest is a reviewed PR that changes `pins.json` and its
consumers together; nothing updates itself.

The compose `rout-*:local` image names are local build outputs for
self-host development only. They are never a deploy reference for the
Swiss nodes: a node runs only a mirrored digest (below).

## Mirrored registry + Cosign verify + SBOM: hard gate

Swiss nodes pull **only** from the mirrored registry, by digest,
after both of these pass for that exact digest:

```sh
ROUT_MIRROR_REGISTRY=<mirror> ROUT_COSIGN_CERT_IDENTITY=<identity> \
  python3 infra/scripts/supply-chain-check.py --require-mirror
# per image: cosign verify <mirror>/<path>@<amd64-digest>
#            cosign verify-attestation --type cyclonedx <mirror>/<path>@<amd64-digest>
```

Missing mirror, missing identity, missing cosign, a failed signature
or a missing CycloneDX SBOM attestation is a hard failure — there is
no fallback to Docker Hub, to a tag, or to "verify later". The
containers CI gate proves the static half on every PR (pins, amd64
build, non-empty CycloneDX SBOM per image, pinned cosign binary, and
the mirror gate refusing when unconfigured). Creating the mirror,
mirroring the pinned digests into it, signing them and attaching the
SBOM attestations is the activation step that still has to happen
before any node pulls anything; until then `--require-mirror`
correctly refuses, which is the point.

## Pre-apply gate

`infra/scripts/pre-apply-gate.sh` is the mandatory path towards any
`tofu apply`: supply-chain pins, `tofu fmt -check`, `tofu init
-backend=false`, `tofu validate` (machine verdict, zero errors),
provider-schema presence for the pinned OpenStack/AWS providers,
`tofu test` with mock providers, `tflint` with warnings as failures,
`checkov` fail-closed, policy check and the infra unit tests. CI runs
this exact script; a missing tool fails the gate instead of skipping
its checks, and no flag subsets or weakens it. The gate itself
authorises nothing: apply additionally needs the Q7 evidence
variables, the mirror/cosign/SBOM gate above, and explicit operator
akkoord.

## Required images (Exit F)

`pins.json` `required_images` names the images the Exit F topology
needs but does not yet pin: `openbao`, `envoy`, `stalwart`,
`postgres-patroni` (custom PG18+Patroni+pgBackRest) and `etcd`.
Static checks record them; `--require-mirror` refuses while any of
them lacks a linux/amd64 manifest digest pin, so no node can pull
them on a tag or from an upstream registry. Pinning one means: exact
version, amd64 manifest digest (index recorded as provenance),
mirror path, Cosign signature and CycloneDX SBOM attestation for
that digest, in the same reviewed change.
