#!/usr/bin/env bash
# Hermetic build, phase 1 (network allowed): fetch every external input
# exactly once, verify it against the hash pins in
# infra/attestation/toolchain.json and the frozen lockfiles, and write
# a vendor directory + manifest that phase 2 (scripts/hermetic-build.sh)
# consumes with --network=none.
#
# Usage: scripts/hermetic-vendor.sh <vendor-dir>
# Env:   SOURCE_DATE_EPOCH (default: HEAD commit time, else 0)
set -euo pipefail

VENDOR="${1:?usage: hermetic-vendor.sh <vendor-dir>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p "$VENDOR"
VENDOR="$(cd "$VENDOR" && pwd)"

SDE="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH="$SDE" TZ=UTC LC_ALL=C

pin() { python3 -c "import json,sys; d=json.load(open('infra/attestation/toolchain.json')); print(eval(sys.argv[1]))" "$1"; }
BUN_IMAGE="$(pin "d['bun']['image']")"
BUN_SLIM_IMAGE="$(pin "d['bun']['slimImage']")"
TOFU_VERSION="$(pin "d['opentofu']['version']")"
TOFU_SHA256="$(pin "d['opentofu']['linuxAmd64ZipSha256']")"
COSIGN_VERSION="$(pin "d['cosign']['version']")"
COSIGN_SHA256="$(pin "d['cosign']['linuxAmd64Sha256']")"
PLATFORM="$(pin "d['targetPlatform']['platform']")"
TFLINT_VERSION="$(pin "d['tflint']['version']")"
TFLINT_SHA256="$(pin "d['tflint']['linuxAmd64ZipSha256']")"

# The Dockerfile defaults must carry the same pins; drift refuses.
grep -qF "$BUN_IMAGE" Dockerfile.hermetic
grep -qF "$BUN_SLIM_IMAGE" Dockerfile.hermetic
grep -qF "$BUN_IMAGE" Dockerfile
grep -qF "$BUN_SLIM_IMAGE" Dockerfile

echo "== base images (digest-pinned) =="
docker pull --quiet --platform "$PLATFORM" "$BUN_IMAGE" >/dev/null
docker pull --quiet --platform "$PLATFORM" "$BUN_SLIM_IMAGE" >/dev/null
for img in "$BUN_IMAGE" "$BUN_SLIM_IMAGE"; do
  arch="$(docker image inspect "$img" --format '{{.Architecture}}/{{.Os}}')"
  [ "$arch" = "amd64/linux" ] || { echo "base $img is $arch, target is amd64/linux" >&2; exit 1; }
done
echo "base platform OK: $PLATFORM (exact Swiss-node target architecture)"
BUN_ID="$(docker image inspect "$BUN_IMAGE" --format '{{.Id}}')"
BUN_SLIM_ID="$(docker image inspect "$BUN_SLIM_IMAGE" --format '{{.Id}}')"
# Local tags phase 2 loads and verifies by image ID, so BuildKit never
# resolves a base over the network.
docker tag "$BUN_IMAGE" rout-vendor/bun:1.3.3
docker tag "$BUN_SLIM_IMAGE" rout-vendor/bun:1.3.3-slim
docker save -o "$VENDOR/base-images.tar" rout-vendor/bun:1.3.3 rout-vendor/bun:1.3.3-slim

echo "== node_modules (frozen lockfile, inside pinned Bun image) =="
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK" 2>/dev/null || true' EXIT
cp package.json bun.lock bunfig.toml "$WORK/"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$WORK:/app" -w /app "$BUN_IMAGE" \
  bun install --frozen-lockfile --ignore-scripts
# Deterministic tar: sorted names, zero owners, SDE mtimes, gzip -n.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SDE" \
  -cf - -C "$WORK" node_modules | gzip -n > "$VENDOR/node_modules.tar.gz"

echo "== OpenTofu binary + providers (hash-pinned) =="
curl -fsSL -o "$WORK/tofu.zip" \
  "https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}/tofu_${TOFU_VERSION}_linux_amd64.zip"
echo "${TOFU_SHA256}  $WORK/tofu.zip" | sha256sum -c -
unzip -q -o "$WORK/tofu.zip" tofu -d "$WORK"
install -m 0755 "$WORK/tofu" "$VENDOR/tofu"
# Provider mirror: downloads exactly the providers the staging config
# requires; versions and hashes are pinned by .terraform.lock.hcl and
# re-verified by `tofu init` in the offline phase.
# providers mirror needs the local modules installed first.
"$VENDOR/tofu" -chdir=infra/opentofu/environments/staging \
  init -backend=false -input=false >/dev/null
"$VENDOR/tofu" -chdir=infra/opentofu/environments/staging \
  providers mirror -platform=linux_amd64 "$VENDOR/providers" >/dev/null
cp infra/opentofu/environments/staging/.terraform.lock.hcl "$VENDOR/terraform.lock.hcl"

echo "== Cosign binary (hash-pinned, for the runtime gate) =="
curl -fsSL -o "$WORK/cosign" \
  "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64"
echo "${COSIGN_SHA256}  $WORK/cosign" | sha256sum -c -
install -m 0755 "$WORK/cosign" "$VENDOR/cosign"

echo "== tflint binary (hash-pinned, pre-apply lint gate) =="
curl -fsSL -o "$WORK/tflint.zip" \
  "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_amd64.zip"
echo "${TFLINT_SHA256}  $WORK/tflint.zip" | sha256sum -c -
unzip -q -o "$WORK/tflint.zip" tflint -d "$WORK"
install -m 0755 "$WORK/tflint" "$VENDOR/tflint"

echo "== manifest =="
python3 - "$VENDOR" "$SDE" "$BUN_IMAGE" "$BUN_ID" "$BUN_SLIM_IMAGE" "$BUN_SLIM_ID" <<'PY'
import hashlib, json, os, subprocess, sys
vendor, sde, bun_image, bun_id, slim_image, slim_id = sys.argv[1:7]
files = {}
for name in sorted(os.listdir(vendor)):
    path = os.path.join(vendor, name)
    if os.path.isfile(path):
        files[name] = hashlib.sha256(open(path, "rb").read()).hexdigest()
# Provider mirror tree: hash every file, keyed by relative path.
for dirpath, _dirs, names in os.walk(os.path.join(vendor, "providers")):
    for name in sorted(names):
        path = os.path.join(dirpath, name)
        rel = os.path.relpath(path, vendor)
        files[rel] = hashlib.sha256(open(path, "rb").read()).hexdigest()
def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
manifest = {
    "schema": "rout-hermetic-vendor/v1",
    "commit": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or None,
    "sourceDateEpoch": int(sde),
    "targetPlatform": "linux/amd64",
    "baseImages": [
        {"reference": bun_image, "imageId": bun_id, "vendorTag": "rout-vendor/bun:1.3.3"},
        {"reference": slim_image, "imageId": slim_id, "vendorTag": "rout-vendor/bun:1.3.3-slim"},
    ],
    "sourcePins": {
        "bun.lock": sha("bun.lock"),
        "package.json": sha("package.json"),
        "infra/attestation/toolchain.json": sha("infra/attestation/toolchain.json"),
        "infra/opentofu/environments/staging/.terraform.lock.hcl": sha(
            "infra/opentofu/environments/staging/.terraform.lock.hcl"),
    },
    "files": files,
}
with open(os.path.join(vendor, "manifest.json"), "w") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
print(json.dumps({"vendoredFiles": len(files), "sourceDateEpoch": int(sde)}, indent=2))
PY
echo "vendor complete: $VENDOR"
