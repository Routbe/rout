#!/usr/bin/env bash
# ROUT Track B: randomized Rust traces replayed in TLC at scale.
# Every fuzz trace must PASS (invariants + snapshot fidelity + trace
# consumed); every mutant trace must FAIL on a named invariant.
# Fail-closed: any missing/extra result exits nonzero.
# Env: TLA_JAR (pinned tla2tools.jar), JAVA, TRACKB_BIN,
#      FUZZ_COUNT (default 400), FUZZ_SEED (default 1000000),
#      JOBS (default 4), TLC_OUT.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${TLA_JAR:?set TLA_JAR to the pinned tla2tools.jar}"
JAVA="${JAVA:-java}"
BIN="${TRACKB_BIN:-./target/release/trackb}"
COUNT="${FUZZ_COUNT:-400}"
SEED="${FUZZ_SEED:-1000000}"
JOBS="${JOBS:-4}"
OUT="${TLC_OUT:-$(mktemp -d)}"
mkdir -p "$OUT/traces" "$OUT/results"
echo "trackb TLC fuzz: count=$COUNT seed_base=$SEED jobs=$JOBS out=$OUT"

"$BIN" emit-fuzz "$OUT/traces" "$COUNT" "$SEED" | tee "$OUT/emit.log"
"$BIN" emit-mutants "$OUT/traces" | tee -a "$OUT/emit.log"
head -n 3 "$OUT/traces/manifest.txt"
# Distinctness: manifest fingerprints must be (near-)all unique.
distinct=$(awk 'NR>1{print $8}' "$OUT/traces/manifest.txt" | sort -u | wc -l)
echo "distinct trace fingerprints: $distinct / $COUNT"
[ "$distinct" -ge $((COUNT - 5)) ] || { echo "FAIL: traces not randomized enough"; exit 1; }

export TLA_JAR JAVA BIN OUT
run_one() {
  local trace="$1" expect="$2"
  local name dir rc
  name="$(basename "$trace" .ndjson)"
  dir="$OUT/results/$name"
  mkdir -p "$dir/tmp"
  cp formal/TraceValidation.tla formal/TraceValidation.cfg "$dir/"
  if ! "$BIN" emit-tla "$trace" > "$dir/TraceData.tla" 2> "$dir/emit-tla.err"; then
    echo "FAIL $name emit-tla" > "$dir/verdict.txt"; return 0
  fi
  set +e
  # Per-run java.io.tmpdir: parallel TLC JVMs otherwise race extracting
  # standard modules (observed: /tmp/Integers.tla parse NPE, rc=150).
  (cd "$dir" && timeout 300 "$JAVA" -Djava.io.tmpdir="$dir/tmp" -Xmx256m -XX:+UseParallelGC \
      -jar "$TLA_JAR" -config TraceValidation.cfg TraceValidation.tla) \
      > "$dir/tlc.log" 2>&1
  rc=$?
  set -e
  if [ "$expect" = pass ]; then
    if [ $rc -eq 0 ] && grep -q "Model checking completed. No error has been found" "$dir/tlc.log"; then
      echo "PASS $name" > "$dir/verdict.txt"
    else
      echo "FAIL $name tlc rc=$rc" > "$dir/verdict.txt"
    fi
  else
    inv=$(grep -oE "Invariant [A-Za-z0-9]+ is violated" "$dir/tlc.log" | head -n1 || true)
    if [ $rc -ne 0 ] && [ -n "$inv" ]; then
      echo "PASS $name mutant-rejected $inv" > "$dir/verdict.txt"
    else
      echo "FAIL $name mutant rc=$rc inv='$inv'" > "$dir/verdict.txt"
    fi
  fi
}
export -f run_one

# Fuzz traces in parallel; mutants after (same mechanism).
ls "$OUT"/traces/fuzz-*.ndjson | \
  xargs -P "$JOBS" -I{} bash -c 'run_one "$1" pass' _ {}
for m in mutant-zero-muse-key mutant-split-view mutant-downgrade mutant-rollback; do
  run_one "$OUT/traces/$m.ndjson" fail
done

pass=$(grep -l '^PASS ' "$OUT"/results/*/verdict.txt | wc -l)
fail=$(grep -l '^FAIL ' "$OUT"/results/*/verdict.txt | wc -l || true)
total=$((COUNT + 4))
echo "TLC FUZZ RESULT: pass=$pass fail=$fail total=$total (fuzz=$COUNT mutants=4)"
grep -h '^PASS .* mutant-rejected' "$OUT"/results/mutant-*/verdict.txt || true
if [ "$fail" -ne 0 ] || [ "$pass" -ne "$total" ]; then
  grep -h '^FAIL ' "$OUT"/results/*/verdict.txt || true
  for d in "$OUT"/results/*/; do
    if grep -q '^FAIL ' "$d/verdict.txt"; then echo "--- $d"; tail -n 30 "$d/tlc.log" 2>/dev/null || true; fi
  done
  exit 1
fi
echo "TLC FUZZ: $COUNT/$COUNT randomized traces PASS, 4/4 mutants FAIL on named invariant" \
  | tee "$OUT/summary.txt"
