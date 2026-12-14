#!/usr/bin/env bash
# Build a dm-verity hash tree for a root filesystem image.
# Usage: build-verity-root.sh <rootfs.img> <verity.img> [salt-hex]
# Prints only the root hash on stdout; diagnostics go to stderr.
# Run in the image pipeline, never on a production node.
set -euo pipefail
ROOTFS="${1:?rootfs image required}"
VERITY="${2:?verity hash image output required}"
SALT="${3:-}"
[ -f "$ROOTFS" ] || { echo "rootfs image not found" >&2; exit 1; }
command -v veritysetup >/dev/null || { echo "veritysetup not installed" >&2; exit 1; }
ARGS=(format --hash=sha256 --data-block-size=4096 --hash-block-size=4096)
if [ -n "$SALT" ]; then
  case "$SALT" in *[!0-9a-fA-F]*) echo "salt must be hex" >&2; exit 1;; esac
  ARGS+=(--salt="$SALT")
fi
OUT="$(veritysetup "${ARGS[@]}" "$ROOTFS" "$VERITY")"
ROOT_HASH="$(printf '%s\n' "$OUT" | awk -F':[[:space:]]+' '/^Root hash:/{print $2}')"
[ -n "$ROOT_HASH" ] || { echo "could not parse root hash" >&2; exit 1; }
printf '%s\n' "$OUT" >&2
printf '%s\n' "$ROOT_HASH"
