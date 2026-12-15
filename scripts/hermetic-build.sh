#!/usr/bin/env bash
# Hermetic build, phase 2 (networkless): verify the vendor manifest,
# prove the network is really off inside build containers, build the
# production image twice with --network=none and no registry pull, and
# require bit-identical OCI tars. Also validates the OpenTofu config
# offline from the vendored provider mirror.
#
# Usage: scripts/hermetic-build.sh <vendor-dir> <output-dir>
# The GitHub runner itself still has a network (checkout/artifact
# download); the proof here is that every build container runs with
# network=none and a probe that must fail. On a self-hosted builder
# the same script runs on a host with no route at all.
set -euo pipefail

VENDOR="${1:?usage: hermetic-build.sh <vendor-dir> <output-dir>}"
OUT="${2:?usage: hermetic-build.sh <vendor-dir> <output-dir>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VENDOR="$(cd "$VENDOR" && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
export TZ=UTC LC_ALL=C

echo "== verify vendor manifest (every file, source pins) =="
python3 - "$VENDOR" <<'PY'
import hashlib, json, os, sys
vendor = sys.argv[1]
manifest = json.load(open(os.path.join(vendor, "manifest.json")))
assert manifest["schema"] == "rout-hermetic-vendor/v1", manifest["schema"]
assert manifest.get("targetPlatform") == "linux/amd64", manifest.get("targetPlatform")
def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
for rel, expected in manifest["files"].items():
    actual = sha(os.path.join(vendor, rel))
    assert actual == expected, f"vendor file {rel} hash mismatch"
for rel, expected in manifest["sourcePins"].items():
    actual = sha(rel)
    assert actual == expected, f"source pin {rel} changed since vendoring"
print(f"manifest OK: {len(manifest['files'])} vendored files, "
      f"{len(manifest['sourcePins'])} source pins, SDE {manifest['sourceDateEpoch']}")
PY
SDE="$(python3 -c "import json; print(json.load(open('$VENDOR/manifest.json'))['sourceDateEpoch'])")"
export SOURCE_DATE_EPOCH="$SDE"

echo "== load base images, verify image IDs =="
docker load -i "$VENDOR/base-images.tar" >/dev/null
python3 - "$VENDOR" <<'PY'
import json, subprocess, sys
manifest = json.load(open(sys.argv[1] + "/manifest.json"))
for base in manifest["baseImages"]:
    actual = subprocess.run(
        ["docker", "image", "inspect", base["vendorTag"], "--format", "{{.Id}}"],
        capture_output=True, text=True, check=True).stdout.strip()
    assert actual == base["imageId"], f"{base['vendorTag']} ID {actual} != pinned {base['imageId']}"
    print(f"base OK: {base['reference']} -> {base['vendorTag']}")
PY

echo "== network probe: must FAIL inside network=none =="
if docker run --rm --network none rout-vendor/bun:1.3.3-slim \
     bun -e 'const r = await fetch("https://registry-1.docker.io/v2/", {signal: AbortSignal.timeout(5000)}); console.log("NETWORK REACHABLE", r.status)' \
     > "$OUT/network-probe.log" 2>&1; then
  echo "HERMETIC FAILURE: network reachable inside network=none container" >&2
  cat "$OUT/network-probe.log" >&2
  exit 1
fi
echo "network probe correctly failed:"
sed 's/^/  /' "$OUT/network-probe.log" | head -n 5

echo "== unpack vendored node_modules into build context =="
rm -rf vendor
mkdir -p vendor
tar -xzf "$VENDOR/node_modules.tar.gz" -C vendor
# The context copy is a build input, never committed.
trap 'rm -rf "$ROOT/vendor"' EXIT

echo "== two networkless builds =="
for n in a b; do
  docker buildx build \
    --network=none \
    --no-cache --platform linux/amd64 \
    --file Dockerfile.hermetic \
    --build-arg "SOURCE_DATE_EPOCH=$SDE" \
    --build-arg "BUN_IMAGE=rout-vendor/bun:1.3.3" \
    --build-arg "BUN_SLIM_IMAGE=rout-vendor/bun:1.3.3-slim" \
    --provenance=false --sbom=false \
    --output "type=oci,dest=$OUT/rout-app-hermetic-$n.tar,rewrite-timestamp=true" \
    . 2>&1 | tail -n 5
done
sha256sum "$OUT/rout-app-hermetic-a.tar" "$OUT/rout-app-hermetic-b.tar"
if ! cmp "$OUT/rout-app-hermetic-a.tar" "$OUT/rout-app-hermetic-b.tar"; then
  echo "REPRODUCIBILITY FAILURE: hermetic OCI tars differ" >&2
  python3 scripts/repro-diff.py "$OUT/rout-app-hermetic-a.tar" "$OUT/rout-app-hermetic-b.tar" || true
  exit 1
fi
DIGEST_JSON="$(node scripts/assurance-graph.mjs oci-digest --tar "$OUT/rout-app-hermetic-a.tar")"
echo "hermetic image: $DIGEST_JSON"
echo "== image config architecture must be exactly linux/amd64 =="
python3 - "$OUT/rout-app-hermetic-a.tar" <<'PYEOF'
import json, sys, tarfile
tar = tarfile.open(sys.argv[1])
index = json.load(tar.extractfile("index.json"))
manifest_digest = index["manifests"][0]["digest"].removeprefix("sha256:")
manifest = json.load(tar.extractfile(f"blobs/sha256/{manifest_digest}"))
config_digest = manifest["config"]["digest"].removeprefix("sha256:")
config = json.load(tar.extractfile(f"blobs/sha256/{config_digest}"))
assert config.get("architecture") == "amd64", config.get("architecture")
assert config.get("os") == "linux", config.get("os")
print("image platform OK: linux/amd64")
PYEOF
echo "== docker tar of the same digest (for SBOM scan) =="
docker buildx build \
  --network=none \
  --platform linux/amd64 \
  --file Dockerfile.hermetic \
  --build-arg "SOURCE_DATE_EPOCH=$SDE" \
  --build-arg "BUN_IMAGE=rout-vendor/bun:1.3.3" \
  --build-arg "BUN_SLIM_IMAGE=rout-vendor/bun:1.3.3-slim" \
  --provenance=false --sbom=false \
  --tag rout-app:hermetic \
  --output "type=docker,dest=$OUT/rout-app-hermetic-docker.tar,rewrite-timestamp=true" \
  . 2>&1 | tail -n 3
docker load -i "$OUT/rout-app-hermetic-docker.tar" >/dev/null
# Bind the loaded image to the hermetic OCI digest by layer digests:
# the docker exporter may rewrite config metadata, but every layer
# blob must be identical to the OCI manifest's layers, in order.
python3 - "$OUT/rout-app-hermetic-a.tar" "$OUT/rout-app-hermetic-docker.tar" <<'PYEOF'
import json, sys, tarfile
oci = tarfile.open(sys.argv[1])
index = json.load(oci.extractfile("index.json"))
manifest_digest = index["manifests"][0]["digest"].removeprefix("sha256:")
manifest = json.load(oci.extractfile(f"blobs/sha256/{manifest_digest}"))
oci_layers = [layer["digest"] for layer in manifest["layers"]]
docker = tarfile.open(sys.argv[2])
docker_manifest = json.load(docker.extractfile("manifest.json"))[0]
docker_layers = []
for layer_path in docker_manifest["Layers"]:
    # blobs/sha256/<digest> or <digest>/layer.tar layouts
    parts = layer_path.split("/")
    digest = parts[2] if parts[0] == "blobs" else parts[0]
    docker_layers.append(f"sha256:{digest}")
print("oci layers   ", oci_layers)
print("docker layers", docker_layers)
assert docker_layers == oci_layers, "loaded image layers != hermetic OCI layers"
print("loaded image layers identical to hermetic OCI digest")
PYEOF
user="$(docker image inspect rout-app:hermetic --format '{{.Config.User}}')"
[ -n "$user" ] && [ "$user" != "root" ] && [ "$user" != "0" ]

echo "== OpenTofu pre-apply gate offline (fmt/validate/test/schema/lint) =="
mkdir -p "$OUT/tofu-home"
cat > "$OUT/tofu-home/cli.tfrc" <<EOF
provider_installation {
  filesystem_mirror {
    path = "/vendor/providers"
  }
}
EOF
docker run --rm --network none \
  -v "$ROOT:/repo:ro" \
  -v "$VENDOR:/vendor:ro" \
  -v "$OUT/tofu-home:/tofu-home" \
  -e TF_CLI_CONFIG_FILE=/tofu-home/cli.tfrc \
  -e HOME=/tofu-home \
  rout-vendor/bun:1.3.3-slim \
  sh -c 'printf "dual_stack_mode = \"own-edge\"\n" > /tmp/target.tfvars && /repo/scripts/tofu-preapply-gate.sh --tofu /vendor/tofu --tflint /vendor/tflint --tfvars /tmp/target.tfvars --root /repo'

python3 - "$OUT" "$SDE" "$DIGEST_JSON" <<'PY'
import hashlib, json, sys
out, sde, digest_json = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])
def sha(name):
    return hashlib.sha256(open(f"{out}/{name}", "rb").read()).hexdigest()
result = {
    "schema": "rout-hermetic-build/v1",
    "network": "none",
    "sourceDateEpoch": sde,
    "imageDigest": digest_json["digest"],
    "configDigest": digest_json["configDigest"],
    "ociTarSha256": [sha("rout-app-hermetic-a.tar"), sha("rout-app-hermetic-b.tar")],
    "bitIdentical": sha("rout-app-hermetic-a.tar") == sha("rout-app-hermetic-b.tar"),
    "targetPlatform": "linux/amd64",
}
assert result["bitIdentical"]
with open(f"{out}/hermetic-result.json", "w") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
print(json.dumps(result, indent=2))
PY
echo "hermetic build OK"
