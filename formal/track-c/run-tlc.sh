#!/usr/bin/env bash
# Model-checks the Track C TLA+ models (slot-drain, totp-lockout,
# audit-outbox) with TLC, same discipline as formal/recovery-v4:
#   1. Main (and live) configs must pass: every invariant, liveness
#      property holds, no deadlock.
#   2. Every mutant (one protection switched off) must FAIL on exactly
#      the property named in its .cfg header.
#   3. Every reachability witness W_* must be reached, so the passes
#      in step 1 are not vacuous.
# Usage: TLA_JAR=/path/tla2tools.jar [JAVA=java] [TLC_WORKERS=auto] ./run-tlc.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORMAL="$(dirname "$HERE")"
JAVA="${JAVA:-java}"
TLA_JAR="${TLA_JAR:?set TLA_JAR to the pinned tla2tools.jar}"
WORKERS="${TLC_WORKERS:-auto}"
OUT="${TLC_OUT:-${RUNNER_TEMP:-/tmp}/tlc-track-c}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

tlc() { # name spec cfg
  local name="$1" spec="$2" cfg="$3" code=0
  "$JAVA" -XX:+UseParallelGC -Xss16m -cp "$TLA_JAR" tlc2.TLC \
    -workers "$WORKERS" -cleanup -metadir "$OUT/states-$name" \
    -config "$cfg" "$spec" > "$OUT/$name.log" 2>&1 || code=$?
  echo "$code"
}

stats() { grep -E "^[0-9]+ states generated|depth of the complete" "$1" | tr '\n' ' ' | sed 's/  */ /g'; }

expect_pass() { # name spec cfg
  local code; code="$(tlc "$1" "$2" "$3")"
  if [ "$code" = 0 ] && grep -q "Model checking completed. No error has been found." "$OUT/$1.log"; then
    echo "PASS  $1: no violation, no deadlock. $(stats "$OUT/$1.log")" | tee -a "$SUMMARY"
  else
    echo "FAIL  $1: TLC exit $code (see $OUT/$1.log)" | tee -a "$SUMMARY"
    grep -E "violated|Error|deadlock" "$OUT/$1.log" | head -5 | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_violation() { # name spec cfg property
  local code first; code="$(tlc "$1" "$2" "$3")"
  first="$(grep -m1 -E "is violated|were violated" "$OUT/$1.log" || true)"
  if [ "$code" != 0 ] && printf '%s' "$first" | grep -qw "$4"; then
    echo "PASS  $1: counterexample found as required -> $first" | tee -a "$SUMMARY"
  else
    echo "FAIL  $1: expected a violation of $4, got exit $code: ${first:-none} (see $OUT/$1.log)" | tee -a "$SUMMARY"
    fail=1
  fi
}

# model-dir module main-cfg [extra-cfg...]
run_model() {
  local dir="$1" module="$2"; shift 2
  local spec="$FORMAL/$dir/$module.tla"
  echo "== $module: main models (must hold)" | tee -a "$SUMMARY"
  local cfg
  for cfg in "$@"; do
    expect_pass "$module-$cfg" "$spec" "$FORMAL/$dir/$cfg.cfg"
  done
  echo "== $module: mutants (must break)" | tee -a "$SUMMARY"
  for cfg in "$FORMAL/$dir"/mutants/*.cfg; do
    local prop
    prop="$(sed -n 's/^\\\* run-tlc.sh requires TLC to report: //p' "$cfg")"
    expect_violation "$module-mutant-$(basename "$cfg" .cfg)" "$spec" "$cfg" "$prop"
  done
  echo "== $module: reachability witnesses (must be reached)" | tee -a "$SUMMARY"
  # TLC resolves a .cfg only below the spec's own directory.
  local wdir w wcfg
  wdir="$(mktemp -d "$FORMAL/$dir/.tlc-witness.XXXXXX")"
  for w in $(grep -oE '^W_[A-Za-z0-9]+' "$spec"); do
    wcfg="$wdir/$w.cfg"
    sed -e '/^INVARIANTS/d' -e '/^PROPERTIES/d' \
      "$FORMAL/$dir/$module.cfg" > "$wcfg"
    echo "INVARIANT $w" >> "$wcfg"
    expect_violation "$module-witness-$w" "$spec" "$wcfg" "$w"
  done
  rm -rf "$wdir"
}

run_model slot-drain SlotDrain SlotDrain SlotDrain_live
run_model totp-lockout TotpLockout TotpLockout
run_model audit-outbox AuditOutbox AuditOutbox

echo | tee -a "$SUMMARY"
if [ "$fail" = 0 ]; then echo "ALL TLC CHECKS PASSED" | tee -a "$SUMMARY"; else echo "TLC CHECKS FAILED" | tee -a "$SUMMARY"; fi
exit "$fail"
