#!/usr/bin/env bash
# Real dm-verity proof (PR #124 rework): format a throwaway rootfs
# image with the production build-verity-root.sh parameters
# (SHA-256, 4096-byte blocks), verify it, then prove tampering is
# caught three ways: flipped data byte, flipped hash-tree byte,
# and a wrong root hash. Where loop devices are available (CI
# with sudo) the data image is also verified through a loopback
# block device, the same shape the kernel verity target reads.
#
# Requires: veritysetup (cryptsetup-bin). Deploys nothing; the
# staging boot proof (panic-on-corruption on a real node) remains
# separate and is not claimed here.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
WORK="$(mktemp -d)"
LOOP_DEV=""
cleanup() {
  if [ -n "$LOOP_DEV" ]; then
    sudo losetup -d "$LOOP_DEV" 2>/dev/null || losetup -d "$LOOP_DEV" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

command -v veritysetup >/dev/null \
  || { echo "veritysetup not installed (cryptsetup-bin)" >&2; exit 1; }
veritysetup --version | head -1

# Deterministic 16 MiB rootfs stand-in (4096 blocks).
python3 - "$WORK/rootfs.img" <<'PY'
import hashlib, sys
with open(sys.argv[1], "wb") as fh:
    for block in range(4096):
        fh.write(hashlib.sha512(f"rout-rootfs-block-{block}".encode()).digest() * 64)
PY

ROOT_HASH="$("$REPO/infra/host/dm-verity/build-verity-root.sh" \
  "$WORK/rootfs.img" "$WORK/verity.img" 2>"$WORK/format.log")"
grep -E "^(Hash type|Data blocks|Root hash):" "$WORK/format.log" || true
[ "${#ROOT_HASH}" -eq 64 ] || { echo "root hash not sha256 hex: $ROOT_HASH" >&2; exit 1; }
echo "verity format: root hash $ROOT_HASH"

veritysetup verify "$WORK/rootfs.img" "$WORK/verity.img" "$ROOT_HASH"
echo "verity verify: clean image OK"

# Loopback block device, where permitted: verify through /dev/loopN.
if command -v losetup >/dev/null; then
  LOOP_DEV="$(sudo -n losetup --find --show --read-only "$WORK/rootfs.img" 2>/dev/null \
    || losetup --find --show --read-only "$WORK/rootfs.img" 2>/dev/null || true)"
fi
if [ -n "$LOOP_DEV" ]; then
  # Loop device is root-owned: verify via sudo, error visible.
  sudo -n veritysetup verify "$LOOP_DEV" "$WORK/verity.img" "$ROOT_HASH"
  echo "verity verify: loopback $LOOP_DEV OK"
  sudo losetup -d "$LOOP_DEV" 2>/dev/null || losetup -d "$LOOP_DEV" || true
  LOOP_DEV=""
else
  echo "verity verify: loopback unavailable here (file verify above is the same hash-tree check); CI runs it with sudo"
  [ "${REQUIRE_LOOPBACK:-0}" = "1" ] \
    && { echo "loopback required but unavailable" >&2; exit 1; }
fi

expect_refused() { # label rootfs verity hash
  if veritysetup verify "$2" "$3" "$4" 2>/dev/null; then
    echo "verity verify ACCEPTED $1" >&2; exit 1
  fi
  echo "verity verify: $1 refused"
}

# 1. One flipped byte in the data image.
cp "$WORK/rootfs.img" "$WORK/rootfs-tampered.img"
python3 - "$WORK/rootfs-tampered.img" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r+b") as fh:
    fh.seek(8192 + 17)
    byte = fh.read(1)
    fh.seek(8192 + 17)
    fh.write(bytes([byte[0] ^ 0x01]))
PY
expect_refused "tampered data block" \
  "$WORK/rootfs-tampered.img" "$WORK/verity.img" "$ROOT_HASH"

# 2. One flipped byte in the hash tree.
cp "$WORK/verity.img" "$WORK/verity-tampered.img"
python3 - "$WORK/verity-tampered.img" <<'PY'
import os, sys
path = sys.argv[1]
size = os.path.getsize(path)
with open(path, "r+b") as fh:
    fh.seek(size - 100)
    byte = fh.read(1)
    fh.seek(size - 100)
    fh.write(bytes([byte[0] ^ 0x01]))
PY
expect_refused "tampered hash tree" \
  "$WORK/rootfs.img" "$WORK/verity-tampered.img" "$ROOT_HASH"

# 3. Wrong root hash (what a swapped manifest would present).
WRONG_HASH="$(printf '0%.0s' $(seq 1 64))"
expect_refused "wrong root hash" \
  "$WORK/rootfs.img" "$WORK/verity.img" "$WRONG_HASH"

echo "DM-VERITY PROOF PASS"
