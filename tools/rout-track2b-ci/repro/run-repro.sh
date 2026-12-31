#!/usr/bin/env bash
# Cross TZ/locale/user/path double-build, 0-byte diff + diffoscope.
# Runs inside the digest-pinned rust container (workflow job).
set -euo pipefail
cd "$(dirname "$0")/.."
echo "container tools:"; rustc -vV; cargo --version
sha256sum "$(command -v cargo)" "$(command -v rustc)"
build_one() { # dir tz lang umask user
  local dir=$1 tz=$2 lang=$3 um=$4 user=$5
  rm -rf "$dir"; mkdir -p "$dir"
  cp -r ct-harness/Cargo.toml ct-harness/Cargo.lock ct-harness/src "$dir/"
  chmod -R a+rwX "$dir"
  ( umask "$um"
    if [ "$user" = nobody ]; then
      runuser -u nobody -- env HOME="$dir" TZ="$tz" LANG="$lang" LC_ALL="$lang" \
        SOURCE_DATE_EPOCH=1767225600 CARGO_INCREMENTAL=0 \
        RUSTFLAGS="--remap-path-prefix=$dir=/build --remap-path-prefix=$HOME=/home" \
        cargo build --release --locked --manifest-path "$dir/Cargo.toml" \
          --target-dir "$dir/target"
    else
      env HOME="$dir" TZ="$tz" LANG="$lang" LC_ALL="$lang" \
        SOURCE_DATE_EPOCH=1767225600 CARGO_INCREMENTAL=0 \
        RUSTFLAGS="--remap-path-prefix=$dir=/build --remap-path-prefix=$HOME=/home" \
        cargo build --release --locked --manifest-path "$dir/Cargo.toml" \
          --target-dir "$dir/target"
    fi )
}
build_one /tmp/a Europe/Brussels nl_BE.UTF-8 022 root
build_one /tmp/longer-path-b America/New_York en_US.UTF-8 077 nobody
A=/tmp/a/target/release/rout-track2b-ct-harness
B=/tmp/longer-path-b/target/release/rout-track2b-ct-harness
sha256sum "$A" "$B"
if cmp "$A" "$B"; then echo "REPRORESULT cmp=0-byte-identical verdict=PASS";
else echo "REPRORESULT cmp=DIFF verdict=FAIL" >&2; exit 1; fi
command -v diffoscope >/dev/null || { echo "BLOCKED: diffoscope absent" >&2; exit 1; }
diffoscope --version
if diffoscope "$A" "$B" > /tmp/diffoscope.out 2>&1; then
  echo "REPRORESULT diffoscope=no-differences verdict=PASS"
else
  echo "REPRORESULT diffoscope=DIFF verdict=FAIL" >&2; head -n 50 /tmp/diffoscope.out; exit 1
fi
mkdir -p /tmp/track2b-out
cp "$A" /tmp/track2b-out/rout-track2b-ct-harness
python3 repro/provenance.py generate /tmp/track2b-out/rout-track2b-ct-harness \
  /tmp/track2b-out/provenance.intoto.json ct-harness/Cargo.lock ct-harness/Cargo.toml ct-harness/src/main.rs
python3 repro/provenance.py verify /tmp/track2b-out/rout-track2b-ct-harness \
  /tmp/track2b-out/provenance.intoto.json
cat /tmp/track2b-out/provenance.intoto.json
