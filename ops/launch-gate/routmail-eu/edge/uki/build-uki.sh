#!/usr/bin/env bash
# ROUT / Delplanche — UKI/dm-verity build skeleton. Dry-run default.
# --execute requires the pinned toolchain + signed root hash; absent
# tools = BLOCKED (exit 3), never a partial/fake image.
set -u
EXECUTE=0
ROOT_HASH=""
while [ $# -gt 0 ]; do
  case "$1" in
    --execute) EXECUTE=1; shift ;;
    --root-hash) ROOT_HASH="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

echo "uki plan:"
echo " 1. verify base image digest + Cosign + SBOM (mirror gate)"
echo " 2. mkosi/repart: ESP + dm-verity root + hash partition"
echo " 3. veritysetup format -> root hash into ROUTMF03 manifest"
echo " 4. systemd-ukify: kernel+initrd+KSPP cmdline, hardware-signed"
echo " 5. upload to Glance by name; tofu data lookup resolves it"

if [ "$EXECUTE" -eq 0 ]; then
  echo "DRY-RUN complete: no image built."
  exit 0
fi
for tool in mkosi systemd-ukify veritysetup cosign; do
  command -v "$tool" >/dev/null || { echo "BLOCKED tool absent: $tool" >&2; exit 3; }
done
printf '%s' "$ROOT_HASH" | grep -Eq '^[0-9a-f]{64}$' \
  || { echo "FAIL --root-hash must be the signed 64-hex verity root hash" >&2; exit 2; }
echo "BLOCKED image build is an apply-gate step with owner signing; not run here" >&2
exit 3
