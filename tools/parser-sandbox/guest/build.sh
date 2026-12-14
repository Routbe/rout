#!/usr/bin/env bash
# Rebuild the committed guest module from source and, with --check,
# fail unless the bytes equal the committed rout-parsers.wasm. The
# host embeds those exact bytes and pins their SHA-256, so a drift
# here is a build failure, never a silent parser change.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HERE/target}"
# Path remapping keeps the build reproducible across checkout paths.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HERE=/rout-parsers --remap-path-prefix=$HOME=/home"
cargo build --release --locked --target wasm32-unknown-unknown --manifest-path "$HERE/Cargo.toml"
BUILT="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/rout_parsers.wasm"
if [ "${1:-}" = "--check" ]; then
  cmp "$BUILT" "$HERE/rout-parsers.wasm" || {
    echo "FAIL rebuilt guest differs from committed rout-parsers.wasm" >&2
    sha256sum "$BUILT" "$HERE/rout-parsers.wasm" >&2
    exit 1
  }
  echo "guest reproducible: $(sha256sum "$HERE/rout-parsers.wasm" | cut -d' ' -f1)"
else
  cp "$BUILT" "$HERE/rout-parsers.wasm"
  sha256sum "$HERE/rout-parsers.wasm"
fi
