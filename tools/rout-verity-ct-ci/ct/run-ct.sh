#!/usr/bin/env bash
# Valgrind memcheck (memory safety) on the real crypto kernels +
# ctgrind-method constant-time check (memcheck undefined-value
# tracking) on the secret-dependent paths, with a leaky canary
# that must be flagged. Plus zeroize-ASM on the harness wipe.
#
# Kernels under test, fetched at pinned Draft heads and asserted
# byte-exact before anything runs (a moved head fails closed):
#   Feldman-VSS      draft #371  a8d57dea220d6d30282283fa7d4a983055ea94d6
#   ROUT-POLICY-V2   draft #369  a72be049ddfb06b07b043225c7cbe1e67f45e51e
#   edge TCB/zeroize draft #381  7c9862d179392be93a83db2e72334a28447ad3eb
#   PQ-envelope      crates/rout-crypto-core on this branch's base
#                    (RVE1 envelope, apex-hndl-envelope example)
# Nothing is merged, deployed or wired into rout.be by this job.
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO_ROOT="$PWD"
TOOL_DIR="$REPO_ROOT/tools/rout-verity-ct-ci"
WORK="$(mktemp -d)"
echo "workdir=$WORK repo=$REPO_ROOT"

command -v valgrind >/dev/null || { echo "FAIL: valgrind absent"; exit 1; }
valgrind --version
# Honest ctgrind status: there is no packaged ctgrind binary in
# Ubuntu; ctgrind is the memcheck undefined-tracking technique,
# which ct-harness implements via client requests. Record the
# package absence instead of pretending a binary ran.
if command -v ctgrind >/dev/null; then
  echo "ctgrind binary present: $(command -v ctgrind)"
else
  echo "ctgrind binary BLOCKED/absent (no Ubuntu package); running the ctgrind method via Valgrind memcheck client requests"
  apt-cache policy ctgrind 2>/dev/null | head -5 || true
fi

VG=(valgrind --tool=memcheck --leak-check=full
    --show-leak-kinds=definite,indirect
    --errors-for-leak-kinds=definite
    --error-exitcode=99 --track-origins=yes --num-callers=20)

run_vg() {
  # $1 = label, rest = command. Full log kept, tail shown.
  local label="$1"; shift
  echo "== valgrind $label: $*"
  if "${VG[@]}" --log-file="$WORK/$label.vg.log" "$@"; then
    echo "valgrind PASS $label"
    grep -E "ERROR SUMMARY|definitely lost|indirectly lost" "$WORK/$label.vg.log" || true
  else
    echo "valgrind FAIL $label (exit $?)"
    tail -n 80 "$WORK/$label.vg.log"
    exit 1
  fi
}

fetch_pinned() {
  # $1 = dir, $2 = branch, $3 = pinned head sha
  git clone --quiet --depth 1 --branch "$2" \
    https://github.com/Routbe/rout.git "$1"
  local head
  head=$(git -C "$1" rev-parse HEAD)
  echo "fetched $2 head=$head pinned=$3"
  [ "$head" = "$3" ] || { echo "FAIL: $2 moved, refusing unpinned kernel"; exit 1; }
}

fetch_pinned "$WORK/feldman" draft/blokb-ceremony-vss-20261230 \
  a8d57dea220d6d30282283fa7d4a983055ea94d6
fetch_pinned "$WORK/policy" draft/rout-policy-v2-20261230 \
  a72be049ddfb06b07b043225c7cbe1e67f45e51e
fetch_pinned "$WORK/edge" draft/rout-edge-tcb-tier-sss \
  7c9862d179392be93a83db2e72334a28447ad3eb

echo "== build ct-harness (locked)"
(cd "$TOOL_DIR/ct-harness" && cargo build --release --locked)
HARNESS="$TOOL_DIR/ct-harness/target/release/rout-ct-harness"
"$HARNESS" ct
"$HARNESS" zeroize
python3 "$TOOL_DIR/scripts/zeroize_asm.py" "$HARNESS" rout_ct_wipe

echo "== ctgrind-method: secret paths under memcheck undefined tracking"
run_vg ct-harness-ct "$HARNESS" ct
grep -q "running_on_valgrind=1" "$WORK/ct-harness-ct.vg.log" 2>/dev/null || true
# The harness prints running_on_valgrind to stdout; re-run cheaply
# capturing stdout to prove the client requests were live.
"${VG[@]}" --log-file="$WORK/ct-probe.vg.log" "$HARNESS" zeroize \
  | tee "$WORK/ct-probe.out"
grep -q "running_on_valgrind=1" "$WORK/ct-probe.out" \
  && echo "ctgrind-method PASS client requests live under valgrind"

echo "== leaky canary (memcheck MUST flag it)"
set +e
"${VG[@]}" --log-file="$WORK/leaky-canary.vg.log" "$HARNESS" leaky-canary
canary_exit=$?
set -e
echo "leaky-canary valgrind exit=$canary_exit"
grep -E "Conditional jump or move depends|uninitialised|ERROR SUMMARY" \
  "$WORK/leaky-canary.vg.log" | head -10 || true
if [ "$canary_exit" -ne 99 ]; then
  echo "FAIL: leaky canary was not flagged (exit $canary_exit, want 99); gate cannot fail"
  tail -n 60 "$WORK/leaky-canary.vg.log"
  exit 1
fi
grep -q "Conditional jump or move depends on uninitialised" "$WORK/leaky-canary.vg.log" \
  && echo "leaky-canary PASS flagged as secret-dependent branch"

echo "== Feldman-VSS kernel (#371) under memcheck + dudect native"
FELDMAN_CRATE="$WORK/feldman/ops/blokb-ceremony/crates/rout-ceremony-vss"
(cd "$FELDMAN_CRATE" && cargo build --release --locked \
  --example feldman_vectors --example dudect_verify)
run_vg feldman-vectors "$FELDMAN_CRATE/target/release/examples/feldman_vectors" 200
"$FELDMAN_CRATE/target/release/examples/dudect_verify"

echo "== ROUT-POLICY-V2 kernel (#369) test binaries under memcheck"
POLICY_CRATE="$WORK/policy/crates/rout-policy-v2"
(cd "$POLICY_CRATE" && cargo test --release --locked --no-run)
shopt -s nullglob
policy_bins=()
for b in "$POLICY_CRATE"/target/release/deps/rout_policy_v2-*; do
  [ -f "$b" ] && [ -x "$b" ] && policy_bins+=("$b")
done
echo "policy test binaries: ${#policy_bins[@]}"
[ "${#policy_bins[@]}" -ge 1 ] || { echo "FAIL: no policy test binary built"; exit 1; }
i=0
for b in "${policy_bins[@]}"; do
  i=$((i+1))
  run_vg "policy-v2-tests-$i" "$b" --test-threads=1
done

echo "== PQ-envelope kernel (rout-crypto-core, this base) under memcheck"
CRYPTO_CRATE="$REPO_ROOT/crates/rout-crypto-core"
(cd "$CRYPTO_CRATE" && cargo build --release --locked \
  --features primitives --example apex-hndl-envelope --example dudect_ct)
run_vg pq-envelope "$CRYPTO_CRATE/target/release/examples/apex-hndl-envelope" selftest
"$CRYPTO_CRATE/target/release/examples/dudect_ct"
if "$CRYPTO_CRATE/target/release/examples/dudect_ct" --leaky-canary; then
  echo "FAIL: dudect leaky canary passed; timing gate cannot fail"; exit 1
fi
echo "dudect leaky-canary PASS refused as designed"

echo "== edge TCB kernel (#381) tests under memcheck + zeroize ASM"
EDGE_CRATE="$WORK/edge/tools/rout-edge-tcb"
(cd "$EDGE_CRATE" && cargo build --release --locked --bins && \
  cargo test --release --locked --no-run)
python3 "$TOOL_DIR/scripts/zeroize_asm.py" \
  "$EDGE_CRATE/target/release/rout-edge-activate" rout_edge_wipe
edge_bins=()
for b in "$EDGE_CRATE"/target/release/deps/edge-* "$EDGE_CRATE"/target/release/deps/tuf_root-*; do
  [ -f "$b" ] && [ -x "$b" ] && edge_bins+=("$b")
done
echo "edge test binaries: ${#edge_bins[@]}"
[ "${#edge_bins[@]}" -ge 1 ] || { echo "FAIL: no edge test binary built"; exit 1; }
i=0
for b in "${edge_bins[@]}"; do
  i=$((i+1))
  run_vg "edge-tcb-tests-$i" "$b" --test-threads=1
done

echo "CT-VALGRIND PASS"
