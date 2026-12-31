#!/usr/bin/env bash
# Track 2B ctgrind-method gate. ROUT / Delplanche. Draft-only.
# Real Valgrind memcheck undefined-value tracking (ctgrind method):
# no packaged ctgrind binary exists; harness issues
# VALGRIND_MAKE_MEM_UNDEFINED client requests directly.
set -euo pipefail
cd "$(dirname "$0")/.."
HARNESS=ct-harness/target/release/rout-track2b-ct-harness
command -v valgrind >/dev/null || { echo "BLOCKED: valgrind absent" >&2; exit 1; }
valgrind --version
apt-cache policy ctgrind 2>/dev/null | head -3 || true
cargo build --release --locked --manifest-path ct-harness/Cargo.toml
echo "== native (no taint) all ops"
"$HARNESS" ct
"$HARNESS" zeroize
echo "== zeroize ASM under fat LTO"
python3 scripts/zeroize_asm.py "$HARNESS" rout_ct_wipe
WORK=$(mktemp -d)
VG=(valgrind --tool=memcheck --error-exitcode=99 --track-origins=yes
    --leak-check=full --errors-for-leak-kinds=definite)
echo "== leaky canary MUST be flagged"
if "${VG[@]}" --log-file="$WORK/canary.log" "$HARNESS" leaky-canary >"$WORK/canary.out" 2>&1; then
  echo "FAIL: leaky canary not flagged; gate broken" >&2; exit 1
fi
grep -c "Conditional jump or move depends on uninitialised" "$WORK/canary.log" || true
echo "canary flagged OK"
fail=0
while IFS=$'\t' read -r op class max crate; do
  case "$op" in ''|'#'*) continue;; esac
  set +e
  "${VG[@]}" --log-file="$WORK/$op.log" "$HARNESS" "ct-$op" >"$WORK/$op.out" 2>&1
  rc=$?
  set -e
  flagged=$(grep -c "depends on uninitialised\|Uninitialised value was created" "$WORK/$op.log" || true)
  errors=$(grep -oE "ERROR SUMMARY: [0-9]+" "$WORK/$op.log" | grep -oE "[0-9]+" | head -1 || echo "?")
  echo "CTRESULT op=$op class=$class rc=$rc flagged_lines=$flagged error_summary=$errors crate=$crate"
  cat "$WORK/$op.out"
  if [ "$class" = clean ] && { [ "$rc" -ne 0 ] || [ "$flagged" -ne 0 ]; }; then
    echo "FAIL: $op expected clean" >&2; grep -m5 -A3 "uninitialised" "$WORK/$op.log" || true; fail=1
  fi
  if [ "$class" = flagged-ratchet ] && [ "$flagged" -gt "$max" ]; then
    echo "FAIL: $op flagged $flagged > ratchet $max" >&2; fail=1
  fi
done < ct/expected.tsv
[ "$fail" -eq 0 ] && echo "ctgrind gate PASS (per-crate table above; flagged-ratchet is NOT a clean claim)"
exit "$fail"
