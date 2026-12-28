#!/bin/sh
# Cross-distro reproducible build of rout-activate (wave2 Task B).
# Runs INSIDE a pinned Debian or Alpine container (see
# .github/workflows/reproducible-rout-pull.yml; images are the
# digest-pinned postgres:18.1 / postgres:18.1-alpine from
# infra/supply-chain/pins.json, used purely as distro bases).
# Installs the pinned Rust toolchain 1.95.0 + musl target, then
# builds rout-activate (feature `activate` only: no ring/rustls,
# no C compiler in the graph) with the rustc-bundled rust-lld
# linker and self-contained musl crt, so the only inputs are the
# pinned toolchain tarball and the locked sources. The workflow
# builds in both distros and requires cmp 0-byte diff.
# Usage: cross-distro-build.sh <output-path>
set -eu
OUT="$1"
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  # gcc only links host build scripts/proc-macros; the target
  # binary links with rust-lld (see RUSTFLAGS below).
  apt-get install -y -qq curl ca-certificates musl musl-tools binutils >/dev/null
  export CC=musl-gcc
  ln -sf "$(command -v musl-gcc)" /usr/local/bin/cc
  mkdir -p /usr/lib/x86_64-linux-musl
  cp /out/libgcc_s.so.1 /usr/lib/libgcc_s.so.1
  cp /out/libgcc_s.so.1 /usr/lib/x86_64-linux-musl/libgcc_s.so.1
  printf '/usr/lib/x86_64-linux-musl:/usr/lib:/lib\n' > /etc/ld-musl-x86_64.path
  DISTRO=debian
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache curl ca-certificates gcc musl-dev binutils >/dev/null
  export CC=gcc
  DISTRO=alpine
else
  echo "CROSS_DISTRO_FAIL unknown distro" >&2
  exit 1
fi
cat /etc/os-release | head -2
export RUSTUP_HOME=/tmp/rustup CARGO_HOME=/tmp/cargo HOME=/tmp/home
mkdir -p "$HOME" "$CARGO_HOME"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
  sh -s -- -y --default-host x86_64-unknown-linux-musl --default-toolchain 1.95.0 --profile minimal \
    --target x86_64-unknown-linux-musl --no-modify-path
export PATH="$CARGO_HOME/bin:$PATH"
rustc -vV
SYSROOT="$(rustc --print sysroot)"
cd /build/tools/rout-manifest-verify
export SOURCE_DATE_EPOCH=0 ZERO_AR_DATE=1 CARGO_INCREMENTAL=0
# Same parallelism/locale/timezone in both distros. The
# .comment is removed after the build (below): gnu-host and
# musl-host rust-lld embed different LLD version strings there
# (only content diff found by section/strings diagnostics).
export CARGO_BUILD_JOBS=1 LC_ALL=C TZ=UTC
export RUSTFLAGS="--remap-path-prefix=/build=. --remap-path-prefix=/tmp/cargo=.cargo-home --remap-path-prefix=/tmp/rustup=.rustup --remap-path-prefix=$SYSROOT=.sysroot -C target-feature=+crt-static -C relocation-model=pic -C target-cpu=generic -C linker=rust-lld -C linker-flavor=ld.lld -C link-arg=--build-id=none -C link-arg=--sort-section=name"
cargo build --release --locked --target x86_64-unknown-linux-musl \
  --no-default-features --features activate --bin rout-activate
mkdir -p "$(dirname "$OUT")"
cp target/x86_64-unknown-linux-musl/release/rout-activate "$OUT"
objcopy --remove-section .comment "$OUT" "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "CROSS_DISTRO distro=$DISTRO sha256=$(sha256sum "$OUT" | cut -d' ' -f1) size=$(stat -c%s "$OUT" 2>/dev/null || stat -f%z "$OUT")"
