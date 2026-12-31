#!/usr/bin/env bash
# Model-checks the Genesis ratchet + ROUT-POLICY-V2 state machine with TLC.
#   1. The three main models must pass: GenesisRatchet (2 verifiers,
#      genesis v0 -> hardware v1 -> multi-vendor v2 -> rotation, fork
#      adversary variant, 1 compromised signer, delay/drop/replay/restart),
#      GenesisRatchet_faults (all adversary shapes, clock drift, expiry,
#      restart) and GenesisRatchet_live (ratchet completes under fairness).
#      No invariant/action-property violation and no deadlock.
#   2. Every mutant (one protection switched off) must FAIL on exactly the
#      property named in its .cfg header, which proves that property and
#      that protection are load-bearing.
#   3. Every reachability witness W_* must be reached (TLC must violate
#      it), which proves the interesting situations are actually explored
#      and the passes in step 1 are not vacuous.
# Usage: TLA_JAR=/path/tla2tools.jar [JAVA=java] [TLC_WORKERS=auto] ./run-tlc.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAVA="${JAVA:-java}"
TLA_JAR="${TLA_JAR:?set TLA_JAR to the pinned tla2tools.jar}"
WORKERS="${TLC_WORKERS:-auto}"
OUT="${TLC_OUT:-${RUNNER_TEMP:-/tmp}/tlc-genesis-ratchet}"
SPEC="$HERE/GenesisRatchet.tla"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

tlc() { # name cfg [extra tlc args...]
  local name="$1" cfg="$2" code=0
  shift 2
  "$JAVA" -XX:+UseParallelGC -Xss16m -cp "$TLA_JAR" tlc2.TLC \
    -workers "$WORKERS" -cleanup -metadir "$OUT/states-$name" \
    "$@" -config "$cfg" "$SPEC" > "$OUT/$name.log" 2>&1 || code=$?
  echo "$code"
}

stats() { grep -E "^[0-9]+ states generated|depth of the complete" "$1" | tr '\n' ' ' | sed 's/  */ /g'; }

expect_pass() { # name cfg
  local code; code="$(tlc "$1" "$2")"
  if [ "$code" = 0 ] && grep -q "Model checking completed. No error has been found." "$OUT/$1.log"; then
    echo "PASS  $1: no violation, no deadlock. $(stats "$OUT/$1.log")" | tee -a "$SUMMARY"
  else
    echo "FAIL  $1: TLC exit $code (see $OUT/$1.log)" | tee -a "$SUMMARY"
    grep -E "violated|Error|deadlock" "$OUT/$1.log" | head -5 | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_violation() { # name cfg property [extra tlc args...]
  local name="$1" cfg="$2" prop="$3" code first
  shift 3
  code="$(tlc "$name" "$cfg" "$@")"
  first="$(grep -m1 -E "is violated|were violated" "$OUT/$name.log" || true)"
  if [ "$code" != 0 ] && printf '%s' "$first" | grep -qw "$prop"; then
    echo "PASS  $name: counterexample found as required -> $first" | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected a violation of $prop, got exit $code: ${first:-none} (see $OUT/$name.log)" | tee -a "$SUMMARY"
    fail=1
  fi
}

echo "== Main models (must hold)" | tee -a "$SUMMARY"
for cfg in GenesisRatchet GenesisRatchet_faults GenesisRatchet_live; do
  expect_pass "$cfg" "$HERE/$cfg.cfg"
done

echo "== Mutants (must break)" | tee -a "$SUMMARY"
for cfg in "$HERE"/mutants/*.cfg; do
  prop="$(sed -n 's/^\\\* run-tlc.sh requires TLC to report: //p' "$cfg")"
  expect_violation "mutant-$(basename "$cfg" .cfg)" "$cfg" "$prop"
done

echo "== Reachability witnesses (must be reached)" | tee -a "$SUMMARY"
# TLC resolves a .cfg only below the spec's own directory.  Witness runs
# drop the VIEW/SYMMETRY quotient (the witness flags are quotiented out
# of the safety models) and shrink the bounds per witness (1 verifier,
# fewer epochs / adversary shapes): every trace of a shrunk model is a
# trace of the full model, so reachability in the shrunk model proves
# reachability in the full model, without enumerating its whole graph.
WDIR="$(mktemp -d "$HERE/.tlc-witness.XXXXXX")"
trap 'rm -rf "$WDIR"' EXIT
witness() { # witness base-cfg maxepoch attackmode maxattackepoch maxnow drift validity
  local cfg="$WDIR/$1.cfg"
  sed -e '/^INVARIANTS/d' -e '/^PROPERTIES/d' -e '/^VIEW/d' -e '/^SYMMETRY/d' \
      -e 's/Nodes = {n1, n2}/Nodes = {n1}/' \
      -e "s/MaxEpoch = [0-9]*/MaxEpoch = $3/" \
      -e "s/AttackMode = [0-9]*/AttackMode = $4/" \
      -e "s/MaxAttackEpoch = [0-9]*/MaxAttackEpoch = $5/" \
      -e "s/MaxNow = [0-9]*/MaxNow = $6/" \
      -e "s/Drift = [0-9]*/Drift = $7/" \
      -e "s/Validity = [0-9]*/Validity = $8/" \
      "$HERE/$2.cfg" > "$cfg"
  echo "INVARIANT $1" >> "$cfg"
  expect_violation "witness-$1" "$cfg" "$1"
}
#            witness                    base                  epoch atk maxatk now drift validity
witness W_Tier1Reached           GenesisRatchet        2 0 1 0 0 6
witness W_Tier2Reached           GenesisRatchet        3 0 1 0 0 6
witness W_RotationReached        GenesisRatchet        4 0 1 0 0 6
witness W_ReplayRejected         GenesisRatchet        2 0 1 0 0 6
witness W_ForkRejected           GenesisRatchet        2 1 2 0 0 6
witness W_RestartAfterAccept     GenesisRatchet        2 0 1 0 0 6
witness W_CatchUpJump            GenesisRatchet        4 0 1 0 0 6
witness W_DropExercised          GenesisRatchet        2 0 1 0 0 6
witness W_CompromisedDoubleSigned GenesisRatchet       2 1 2 0 0 6
witness W_ExpiredRejected        GenesisRatchet_faults 2 2 2 5 1 4
witness W_DowngradeRejected      GenesisRatchet_faults 2 2 2 5 1 4
witness W_DriftAccept            GenesisRatchet_faults 2 2 2 5 1 4

echo | tee -a "$SUMMARY"
if [ "$fail" = 0 ]; then echo "ALL TLC CHECKS PASSED" | tee -a "$SUMMARY"; else echo "TLC CHECKS FAILED" | tee -a "$SUMMARY"; fi
exit "$fail"
