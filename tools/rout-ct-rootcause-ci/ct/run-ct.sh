#!/usr/bin/env bash
# Track2 ctgrind root-cause gate. ROUT / Delplanche. Draft-only.
# Real Valgrind memcheck undefined-value tracking (ctgrind method).
# Unlike Draft #391's gate, every flagged stack is printed
# (unique-stack table per op), and each flagged path is split
# into seal/open and keygen/deser/sign units, A/B fips204
# 0.4.6 vs 0.5.2, autodetect-SIMD vs soft-backend builds.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v valgrind >/dev/null || { echo "BLOCKED: valgrind absent" >&2; exit 1; }
valgrind --version
rustc --version
python3 -c "
flags = next(ln.split(':',1)[1].split() for ln in open('/proc/cpuinfo') if ln.startswith('flags'))
print('cpuflags:', ' '.join(f for f in ('avx','avx2','avx512f','sse4_1','ssse3') if f in flags))
"

build() { # name rustflags
  local name="$1" flags="$2"
  echo "== build $name RUSTFLAGS=$flags"
  RUSTFLAGS="$flags" cargo build --release --locked \
    --manifest-path harness/Cargo.toml --target-dir "harness/target-$name"
}
build default ""
# Soft ChaCha20/Poly1305 backends: if a flag survives here it is
# not a SIMD artefact; if it vanishes, it was backend-specific.
build soft '--cfg chacha20_backend="soft" --cfg poly1305_backend="soft"'
# x86-64-v3 (AVX2 compile-time): auto-vectorisation check for
# fips204 (no intrinsics of its own) + AVX2 AEAD backends.
build v3 '-C target-cpu=x86-64-v3'

BIN_DEFAULT=harness/target-default/release/rout-ct-rootcause-harness
BIN_SOFT=harness/target-soft/release/rout-ct-rootcause-harness
BIN_V3=harness/target-v3/release/rout-ct-rootcause-harness

echo "== native (no taint) + equiv 0.4.6 vs 0.5.2"
"$BIN_DEFAULT" native

WORK=$(mktemp -d)
VG=(valgrind --tool=memcheck --error-exitcode=99 --track-origins=yes
    --num-callers=6 --error-limit=no
    --leak-check=full --errors-for-leak-kinds=definite)

run_op() { # label bin mode
  local label="$1" bin="$2" mode="$3"
  set +e
  "${VG[@]}" --log-file="$WORK/$label.log" "$bin" "$mode" >"$WORK/$label.out" 2>&1
  local rc=$?
  set -e
  echo "-- $label rc=$rc"
  cat "$WORK/$label.out"
  python3 scripts/parse_vg.py "$WORK/$label.log" "$label" | tee -a "$WORK/results.txt"
}

echo "== leaky canary MUST be flagged"
run_op canary "$BIN_DEFAULT" canary
grep -q "depends on uninitialised\|Use of uninitialised value" "$WORK/canary.log" \
  || { echo "FAIL: canary not flagged; gate broken" >&2; exit 1; }
echo "canary flagged OK"

# Matrix + stack-allowlist gate (ct/expected.tsv). Any new
# flagged stack or count above the deterministic ratchet fails.
: > "$WORK/results.txt"
run_op canary "$BIN_DEFAULT" canary >/dev/null
for spec in \
  "range-old $BIN_DEFAULT range-old" \
  "range-fixed $BIN_DEFAULT range-fixed" \
  "aead-seal $BIN_DEFAULT aead-seal" \
  "aead-seal-1k $BIN_DEFAULT aead-seal-1k" \
  "aead-seal-soft $BIN_SOFT aead-seal" \
  "aead-seal-1k-soft $BIN_SOFT aead-seal-1k" \
  "aead-open $BIN_DEFAULT aead-open" \
  "aead-open-soft $BIN_SOFT aead-open" \
  "aead-open-v3 $BIN_V3 aead-open" \
  "aead-open-tampered $BIN_DEFAULT aead-open-tampered" \
  "aead-original $BIN_DEFAULT aead-original" \
  "mldsa046-original $BIN_DEFAULT mldsa046-original" \
  "mldsa046-keygen $BIN_DEFAULT mldsa046-keygen" \
  "mldsa046-deser $BIN_DEFAULT mldsa046-deser" \
  "mldsa046-sign $BIN_DEFAULT mldsa046-sign" \
  "mldsa052-original $BIN_DEFAULT mldsa052-original" \
  "mldsa052-keygen $BIN_DEFAULT mldsa052-keygen" \
  "mldsa052-deser $BIN_DEFAULT mldsa052-deser" \
  "mldsa052-sign $BIN_DEFAULT mldsa052-sign" \
  "mldsa052-sign-v3 $BIN_V3 mldsa052-sign" \
  "mldsa046-sign-v3 $BIN_V3 mldsa046-sign" \
; do
  # shellcheck disable=SC2086
  run_op $spec
done

mkdir -p /tmp/ct-rootcause-logs && cp "$WORK"/*.log /tmp/ct-rootcause-logs/
python3 scripts/check_expected.py ct/expected.tsv "$WORK/results.txt"
