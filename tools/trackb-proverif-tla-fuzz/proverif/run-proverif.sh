#!/usr/bin/env bash
# ROUT Track B: ProVerif models + mutants. Fail-closed both ways:
# main models must prove every query true; each mutant must be
# reported false (a mutant proving true means the proof is vacuous).
# Env: PROVERIF (default: proverif), PV_OUT (log dir).
set -euo pipefail
cd "$(dirname "$0")"
PROVERIF="${PROVERIF:-proverif}"
OUT="${PV_OUT:-$(mktemp -d)}"
mkdir -p "$OUT"
command -v "$PROVERIF" >/dev/null || { echo "BLOCKED: proverif not found ($PROVERIF)"; exit 2; }
"$PROVERIF" -help 2>&1 | head -n 2 || true

run_model() { # file expect(true|false) min-results
  local file="$1" expect="$2" min="$3"
  local log="$OUT/${file%.pv}.log"
  set +e
  timeout 600 "$PROVERIF" "$file" > "$log" 2>&1
  local rc=$?
  set -e
  if [ $rc -ne 0 ]; then
    echo "FAIL $file: proverif rc=$rc"; tail -n 40 "$log"; exit 1
  fi
  local n_true n_false n_unproved
  n_true=$(grep -cE '^RESULT .* is true\.$' "$log" || true)
  n_false=$(grep -cE '^RESULT .* is false\.$' "$log" || true)
  n_unproved=$(grep -cE '^RESULT .* cannot be proved' "$log" || true)
  # Reachability queries report "RESULT not event(...) is false" when
  # the event IS reachable; that specific false is non-vacuity proof,
  # any other false in a main model is a real failure.
  local n_reach n_false_other
  n_reach=$(grep -cE '^RESULT not event\(.* is false\.$' "$log" || true)
  n_false_other=$((n_false - n_reach))
  echo "$file: true=$n_true false=$n_false (reachability=$n_reach other=$n_false_other) unproved=$n_unproved (expect $expect, min $min)"
  grep -E '^RESULT ' "$log" || true
  if [ "$n_unproved" -ne 0 ]; then
    echo "FAIL $file: $n_unproved quer(ies) cannot be proved"; exit 1
  fi
  if [ "$expect" = true ]; then
    [ "$n_false_other" -eq 0 ] && [ "$n_true" -ge "$min" ] && [ "$n_reach" -ge 1 ] || {
      echo "FAIL $file: expected >=$min true, 0 non-reachability false, >=1 reachability"; exit 1; }
  else
    [ "$n_true" -eq 0 ] && [ "$n_false" -ge "$min" ] || {
      echo "FAIL $file: MUTANT expected >=$min false and 0 true (vacuous proof?)"; exit 1; }
  fi
}

run_model hybrid-envelope.pv true 4
run_model policy-v2-ratchet.pv true 2
run_model mutant-classical-only.pv false 1
run_model mutant-no-sender-sig.pv false 1
run_model mutant-static-prekey-fs.pv false 1
run_model mutant-policy-no-log.pv false 1
run_model mutant-policy-single-domain.pv false 1
echo "PROVERIF: 2/2 main models all-true, 5/5 mutants false"
