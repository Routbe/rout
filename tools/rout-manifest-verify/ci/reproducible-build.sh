#!/usr/bin/env bash
# Reproducible + offline-vendor proof for a ROUT TCB crate.
#
# Builds the named binaries twice from a vendored source tree and
# requires a 0-byte diff (cmp) plus identical SHA-256. The two
# builds deliberately differ in: source/vendor path (incl. depth),
# HOME/CARGO_HOME, TZ, hostname (UTS namespace when available),
# USER/LOGNAME, locale, umask, file mtimes, and parallelism
# (CARGO_BUILD_JOBS 1 vs 8). SOURCE_DATE_EPOCH is fixed, paths are
# remapped, and the build runs with CARGO_NET_OFFLINE=true, a fresh
# CARGO_HOME with no registry cache, vendored sources only, and --
# when REPRO_NETNS=1 -- inside a network namespace with no network
# at all, so "offline" is proven, not asserted. When
# REPRO_REQUIRE_UID_DIFF=1 (CI), build B must run as a different uid
# (nobody) than build A or the script fails; locally the uids are
# printed honestly and may match.
#
# Usage (from the crate directory):
#   ci/reproducible-build.sh <bin> [<bin>...]
# Env: TARGET (default x86_64-unknown-linux-musl), REPRO_WORK,
#      REPRO_NETNS=1, REPRO_REQUIRE_UID_DIFF=1, CC_<target> for ring.
set -euo pipefail

[ "$#" -ge 1 ] || { echo "usage: $0 <bin>..." >&2; exit 2; }
BINS=("$@")
TARGET="${TARGET:-x86_64-unknown-linux-musl}"
CRATE_DIR="$PWD"
[ -f "$CRATE_DIR/Cargo.lock" ] || { echo "run from crate dir" >&2; exit 2; }

SYSROOT="$(rustc --print sysroot)"
TOOLBIN="$SYSROOT/bin"
WORK="${REPRO_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/rout-repro.XXXXXX")}"
mkdir -p "$WORK"
echo "REPRO work=$WORK target=$TARGET crate=$CRATE_DIR"
echo "REPRO toolchain=$(rustc -V) sysroot=$SYSROOT"

# --- vendor (the only step allowed to touch the network/cache) ---
cargo vendor --locked "$WORK/vendor" > "$WORK/vendor-config.toml"
VENDOR_CRATES="$(find "$WORK/vendor" -mindepth 1 -maxdepth 1 -type d | wc -l)"
echo "REPRO vendor_crates=$VENDOR_CRATES vendor_bytes=$(du -sb "$WORK/vendor" | cut -f1)"
[ "$VENDOR_CRATES" -gt 0 ]

prepare() { # $1=dest root, $2=mtime
  local root="$1"
  mkdir -p "$root/src" "$root/home" "$root/cargo-home"
  # Source copy without build output or any pre-existing vendor dir.
  (cd "$CRATE_DIR" && tar cf - --exclude=./target --exclude=./vendor .) \
    | (cd "$root/src" && tar xf -)
  cp -a "$WORK/vendor" "$root/vendor"
  mkdir -p "$root/src/.cargo"
  cat > "$root/src/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "$root/vendor"
EOF
  find "$root/src" "$root/vendor" -exec touch -d "$2" {} + 2>/dev/null || true
}

# Each build runs through a generated runner script so the
# netns/UTS/uid wrapping stays a single exec (no shell array
# tricks across sudo/unshare boundaries).
build_one() { # $1=label $2=root $3=tz $4=hostname $5=user $6=jobs $7=umask $8=uid-mode $9=locale
  local label="$1" root="$2" tz="$3" host="$4" user="$5" jobs="$6" um="$7" uidmode="$8" locale="$9"
  local cc_var="CC_$(echo "$TARGET" | tr '-' '_')"
  local cc_val="${!cc_var:-}"
  local rustflags="--remap-path-prefix=$root/src=. --remap-path-prefix=$root/vendor=vendor --remap-path-prefix=$root/home=.home --remap-path-prefix=$root/cargo-home=.cargo-home --remap-path-prefix=$SYSROOT=.sysroot -C target-feature=+crt-static -C relocation-model=pic -C link-arg=-Wl,--build-id=none"
  local cflags="-g0 -ffile-prefix-map=$root/src=. -ffile-prefix-map=$root/vendor=vendor -Wdate-time"
  local runner="$WORK/run-$label.sh"
  {
    echo '#!/bin/sh'
    echo 'set -eu'
    printf 'umask %s\n' "$um"
    printf 'export PATH=%s\n' "'$TOOLBIN:/usr/local/bin:/usr/bin:/bin'"
    printf 'export HOME=%s CARGO_HOME=%s RUSTUP_HOME=%s\n' "'$root/home'" "'$root/cargo-home'" "'${RUSTUP_HOME:-$HOME/.rustup}'"
    printf 'export TZ=%s HOSTNAME=%s USER=%s LOGNAME=%s LC_ALL=%s\n' "'$tz'" "'$host'" "'$user'" "'$user'" "'$locale'"
    echo 'export SOURCE_DATE_EPOCH=0 ZERO_AR_DATE=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never'
    printf 'export CARGO_BUILD_JOBS=%s\n' "$jobs"
    printf 'export RUSTFLAGS=%s\n' "'$rustflags'"
    printf 'export CFLAGS=%s TARGET_CFLAGS=%s\n' "'$cflags'" "'$cflags'"
    [ -n "$cc_val" ] && printf 'export %s=%s\n' "$cc_var" "'$cc_val'"
    echo 'id; hostname'
    printf 'cd %s\n' "'$root/src'"
    # Each binary builds with exactly its own feature set
    # (split TCB): rout-fetch=fetch, rout-activate=activate,
    # rout-manifest-verify=none. Feature unification across
    # binaries would put rustls/ring in rout-activate's graph.
    for bin in "${BINS[@]}"; do
      case "$bin" in
        rout-fetch) feats="--no-default-features --features fetch" ;;
        rout-activate) feats="--no-default-features --features activate" ;;
        *) feats="--no-default-features" ;;
      esac
      printf '%s build --release --locked --offline --target %s %s --bin %s\n' "'$TOOLBIN/cargo'" "'$TARGET'" "$feats" "$bin"
    done
  } > "$runner"
  chmod 755 "$runner"
  echo "REPRO build=$label root=$root tz=$tz host=$host user=$user jobs=$jobs umask=$um uidmode=$uidmode"
  if [ "${REPRO_NETNS:-0}" = "1" ]; then
    if [ "$uidmode" = "nobody" ]; then
      if [ "$(id -u)" = "0" ]; then
        unshare -n -u sh -c 'hostname "$1"; exec runuser -u nobody -- "$2"' _ "$host" "$runner"
      else
        sudo unshare -n -u sh -c 'hostname "$1"; exec sudo -u nobody "$2"' _ "$host" "$runner"
      fi
    elif [ "$(id -u)" = "0" ]; then
      unshare -n -u sh -c 'hostname "$1"; exec "$2"' _ "$host" "$runner"
    else
      sudo unshare -n -u sh -c 'hostname "$1"; exec sudo -u "$2" "$3"' _ "$host" "$(id -un)" "$runner"
    fi
  else
    if [ "$uidmode" = "nobody" ]; then
      if [ "$(id -u)" = "0" ]; then runuser -u nobody -- "$runner";
      else sudo -u nobody "$runner"; fi
    else
      "$runner"
    fi
  fi
}

A="$WORK/a"
B="$WORK/deep/deeper/still/b"
prepare "$A" "2020-01-01 00:00:00 UTC"
prepare "$B" "2030-06-15 12:34:56 UTC"
if [ "${REPRO_REQUIRE_UID_DIFF:-0}" = "1" ]; then
  # Build B runs as nobody: it must own its tree, and the toolchain
  # must be world-readable (CI installs it under /opt for this).
  if [ "$(id -u)" = "0" ]; then chown -R nobody:nogroup "$B" 2>/dev/null || chown -R nobody "$B";
  else sudo chown -R nobody:nogroup "$B"; fi
  chmod 755 "$WORK" "$WORK/deep" "$WORK/deep/deeper" "$WORK/deep/deeper/still"
  BMODE=nobody
else
  BMODE=self
fi

build_one a "$A" "UTC" "builder-a" "alice" 1 022 self "C" | tee "$WORK/build-a.log"
build_one b "$B" "Pacific/Kiritimati" "builder-b-different-host" "bob" 8 077 "$BMODE" "C.UTF-8" | tee "$WORK/build-b.log"

# Build B may run as nobody with umask 077: make its artifacts
# readable for the comparison (content is what is compared).
if [ "$(id -u)" = "0" ]; then
  chmod a+rx "$B/src/target" "$B/src/target/$TARGET"
  chmod -R a+rX "$B/src/target/$TARGET/release"
else
  sudo chmod a+rx "$B/src/target" "$B/src/target/$TARGET"
  sudo chmod -R a+rX "$B/src/target/$TARGET/release"
fi
UID_A="$(grep -o 'uid=[0-9]*' "$WORK/build-a.log" | head -1 | cut -d= -f2)"
UID_B="$(grep -o 'uid=[0-9]*' "$WORK/build-b.log" | head -1 | cut -d= -f2)"
echo "REPRO uid_a=$UID_A uid_b=$UID_B"
if [ "${REPRO_REQUIRE_UID_DIFF:-0}" = "1" ] && [ "$UID_A" = "$UID_B" ]; then
  echo "REPRO_FAIL uid difference required but both builds ran as uid $UID_A" >&2
  exit 1
fi

fail=0
for bin in "${BINS[@]}"; do
  pa="$A/src/target/$TARGET/release/$bin"
  pb="$B/src/target/$TARGET/release/$bin"
  ha="$(sha256sum "$pa" | cut -d' ' -f1)"
  hb="$(sha256sum "$pb" | cut -d' ' -f1)"
  size="$(stat -c%s "$pa")"
  if cmp -s "$pa" "$pb" && [ "$ha" = "$hb" ]; then
    echo "REPRO bin=$bin sha256=$ha size=$size diff_bytes=0 PASS"
  else
    echo "REPRO bin=$bin sha256_a=$ha sha256_b=$hb FAIL" >&2
    cmp "$pa" "$pb" | head -5 >&2 || true
    fail=1
  fi
  file "$pa"
  if [ "$TARGET" = "x86_64-unknown-linux-musl" ]; then
    file "$pa" | grep -q "static-pie linked" || { echo "REPRO_FAIL $bin not static-pie" >&2; fail=1; }
    if readelf -l "$pa" | grep -q INTERP; then echo "REPRO_FAIL $bin has PT_INTERP" >&2; fail=1; fi
    if readelf -d "$pa" 2>/dev/null | grep -q NEEDED; then echo "REPRO_FAIL $bin has DT_NEEDED" >&2; fail=1; fi
  fi
  # Negative gate proof: a 1-byte corruption must be caught by cmp.
  cp "$pa" "$WORK/corrupt-$bin"
  printf '\xff' | dd of="$WORK/corrupt-$bin" bs=1 seek=100 conv=notrunc status=none
  if cmp -s "$pa" "$WORK/corrupt-$bin"; then
    echo "REPRO_FAIL negative gate: cmp missed 1-byte corruption in $bin" >&2
    fail=1
  else
    echo "REPRO bin=$bin negative_gate=PASS"
  fi
done
[ "$fail" = "0" ] || exit 1
echo "REPRO_PASS bins=${BINS[*]} target=$TARGET offline_vendor=true netns=${REPRO_NETNS:-0}"
