#!/usr/bin/env bash
# Edge pipeline validation, local == CI steps (minus tool
# installs): fixture -> Glance record -> verity crosscheck
# (Python vs Rust) -> fetch gate -> activate gate (8/8) ->
# tamper refusals. mkfs.erofs/mksquashfs/veritysetup/glance
# CLI absence is reported, not papered over: superblock and
# hash-tree validation here is the pure-Rust implementation.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

for tool in mkfs.erofs mksquashfs veritysetup glance openstack; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "tool present: $tool"
  else
    echo "tool BLOCKED/absent: $tool (pure-Rust validation path used)"
  fi
done

cargo build --release --offline --frozen --bins --examples
FIX="$(mktemp -d)"
./target/release/examples/make_fixture "$FIX" | tee "$FIX/fixture.env"
SALT_HEX="$(grep salt_hex "$FIX/fixture.env" | cut -d= -f2)"
VERITY_ROOT="$(grep verity_root "$FIX/fixture.env" | cut -d= -f2)"

./target/release/examples/verity_root "$FIX/image.erofs" "$SALT_HEX"
python3 ci/verity_crosscheck.py "$FIX/image.erofs" "$SALT_HEX" "$VERITY_ROOT"

./target/release/rout-edge-fetch url "https://images.rout.be/rout/edge-42.img"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: application/octet-stream\r\n\r\n' > "$FIX/head.txt"
./target/release/rout-edge-fetch head "$FIX/head.txt"
if ./target/release/rout-edge-fetch url "https://evil.example/rout/edge-42.img"; then
  echo "FAIL: evil fetch host accepted"; exit 1
fi
echo "fetch gate refusals OK"

./target/release/rout-edge-activate "$FIX/image.erofs" "$FIX/glance.json" \
  "$FIX/frame.bin" "$SALT_HEX" 6 41 --witness-verified 2

# Tamper: flip one image byte -> activate must refuse.
python3 - "$FIX/image.erofs" "$FIX/tampered.img" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[5000] ^= 1
open(sys.argv[2], "wb").write(data)
PY
if ./target/release/rout-edge-activate "$FIX/tampered.img" "$FIX/glance.json" \
    "$FIX/frame.bin" "$SALT_HEX" 6 41 --witness-verified 2; then
  echo "FAIL: tampered image accepted"; exit 1
fi
# Rollback: current epoch == frame epoch -> refuse.
if ./target/release/rout-edge-activate "$FIX/image.erofs" "$FIX/glance.json" \
    "$FIX/frame.bin" "$SALT_HEX" 7 41 --witness-verified 2; then
  echo "FAIL: epoch rollback accepted"; exit 1
fi
echo "pipeline validation OK (fixture in $FIX)"
