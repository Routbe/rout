#!/usr/bin/env bash
# Model-checks the Phase 6A mail models with TLC.
#   1. Both main models must pass: AliasLifecycle (blueprint 10.1
#      invariants Inv1..Inv6 + MsgSettles liveness) and DaneRollover
#      (dual-TLSA safety), with no deadlock.
#   2. Every mutant (one protection switched off) must FAIL on exactly the
#      property named in its .cfg header, which proves that property
#      guards it.  Mutant file names carry their spec: Alias-*.cfg runs
#      against AliasLifecycle.tla, Dane-*.cfg against DaneRollover.tla.
#   3. Every reachability witness W_* in either spec must be reached,
#      which proves the interesting situations (bounded stale accept,
#      NOTIFY invalidation, breaker pause, dual TLSA, rollback, ...) are
#      actually explored and the passes in step 1 are not vacuous.
# Usage: TLA_JAR=/path/tla2tools.jar [JAVA=java] [TLC_WORKERS=auto] ./run-tlc.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAVA="${JAVA:-java}"
TLA_JAR="${TLA_JAR:?set TLA_JAR to the pinned tla2tools.jar}"
WORKERS="${TLC_WORKERS:-auto}"
OUT="${TLC_OUT:-${RUNNER_TEMP:-/tmp}/tlc-mail-6a}"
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

echo "== Main models (must hold)" | tee -a "$SUMMARY"
expect_pass "AliasLifecycle" "$HERE/AliasLifecycle.tla" "$HERE/AliasLifecycle.cfg"
expect_pass "AliasLifecycle_epoch" "$HERE/AliasLifecycle.tla" "$HERE/AliasLifecycle_epoch.cfg"
expect_pass "AliasLifecycle_live" "$HERE/AliasLifecycle.tla" "$HERE/AliasLifecycle_live.cfg"
expect_pass "DaneRollover" "$HERE/DaneRollover.tla" "$HERE/DaneRollover.cfg"

echo "== Mutants (must break)" | tee -a "$SUMMARY"
for cfg in "$HERE"/mutants/*.cfg; do
  base="$(basename "$cfg" .cfg)"
  case "$base" in
    Alias-*) spec="$HERE/AliasLifecycle.tla" ;;
    Dane-*)  spec="$HERE/DaneRollover.tla" ;;
    *) echo "FAIL  mutant-$base: unknown spec prefix" | tee -a "$SUMMARY"; fail=1; continue ;;
  esac
  prop="$(sed -n 's/^\\\* run-tlc.sh requires TLC to report: //p' "$cfg")"
  expect_violation "mutant-$base" "$spec" "$cfg" "$prop"
done

echo "== Reachability witnesses (must be reached)" | tee -a "$SUMMARY"
# TLC resolves a .cfg only below the spec's own directory.
WDIR="$(mktemp -d "$HERE/.tlc-witness.XXXXXX")"
trap 'rm -rf "$WDIR"' EXIT
for specname in AliasLifecycle DaneRollover; do
  spec="$HERE/$specname.tla"
  for w in $(grep -oE '^W_[A-Za-z0-9]+' "$spec"); do
    cfg="$WDIR/$specname-$w.cfg"
    # Witnesses only need reachability: shrink the alias bounds so the
    # search stops at the witness instead of exploring the full model.
    sed -e '/^INVARIANTS/d' -e '/^PROPERTIES/d' \
        -e 's/MaxNow = 4/MaxNow = 3/' -e 's/Threshold = 2/Threshold = 1/' \
        "$HERE/$specname.cfg" > "$cfg"
    echo "INVARIANT $w" >> "$cfg"
    expect_violation "witness-$specname-$w" "$spec" "$cfg" "$w"
  done
done

echo | tee -a "$SUMMARY"
if [ "$fail" = 0 ]; then echo "ALL TLC CHECKS PASSED" | tee -a "$SUMMARY"; else echo "TLC CHECKS FAILED" | tee -a "$SUMMARY"; fi
exit "$fail"
