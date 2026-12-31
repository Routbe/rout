#!/usr/bin/env bash
# ROUT Track 2A: TLC trace validation. Good Rust traces must PASS,
# mutant traces must FAIL on a named invariant. Fail-closed throughout.
# Env: TLA_JAR (pinned tla2tools.jar), JAVA (default: java), TRACK2A_BIN.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${TLA_JAR:?set TLA_JAR to the pinned tla2tools.jar}"
JAVA="${JAVA:-java}"
BIN="${TRACK2A_BIN:-./target/release/track2a}"
OUT="${TLC_OUT:-$(mktemp -d)}"
mkdir -p "$OUT"
summary="$OUT/summary.txt"
: > "$summary"

run_tlc() { # trace-name expect(pass|fail)
  local name="$1" expect="$2"
  local dir="$OUT/$name"
  mkdir -p "$dir"
  cp formal/TraceValidation.tla formal/TraceValidation.cfg "$dir/"
  "$BIN" emit-tla "traces/$name.ndjson" > "$dir/TraceData.tla"
  set +e
  (cd "$dir" && "$JAVA" -XX:+UseParallelGC -jar "$TLA_JAR" -config TraceValidation.cfg TraceValidation.tla) \
    > "$dir/tlc.log" 2>&1
  local rc=$?
  set -e
  local events
  events=$(wc -l < "traces/$name.ndjson")
  if [ "$expect" = pass ]; then
    if [ $rc -ne 0 ]; then
      echo "FAIL $name: TLC rejected a good trace (rc=$rc)" | tee -a "$summary"
      tail -n 40 "$dir/tlc.log"
      exit 1
    fi
    grep -q "Model checking completed. No error has been found" "$dir/tlc.log" || {
      echo "FAIL $name: TLC rc=0 but no clean-completion line" | tee -a "$summary"; exit 1; }
    echo "PASS $name ($events events replayed, invariants hold, trace consumed)" | tee -a "$summary"
  else
    if [ $rc -eq 0 ]; then
      echo "FAIL $name: MUTANT trace passed TLC - validation is vacuous" | tee -a "$summary"
      exit 1
    fi
    local inv
    inv=$(grep -oE "Invariant [A-Za-z0-9]+ is violated" "$dir/tlc.log" | head -n1 || true)
    [ -n "$inv" ] || { echo "FAIL $name: mutant failed without a named invariant" | tee -a "$summary"; tail -n 40 "$dir/tlc.log"; exit 1; }
    echo "PASS $name (mutant correctly rejected: $inv)" | tee -a "$summary"
  fi
}

for t in happy-ratchet chaos-policy-v2 activate-tuf; do run_tlc "$t" pass; done
for t in mutant-zero-muse-key mutant-split-view mutant-downgrade mutant-rollback; do run_tlc "$t" fail; done
echo "TRACE VALIDATION: 3/3 good traces PASS, 4/4 mutants FAIL" | tee -a "$summary"
