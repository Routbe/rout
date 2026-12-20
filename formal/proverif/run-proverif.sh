#!/usr/bin/env bash
# Model-checks the ProVerif theories (login_with_rout,
# yubikey_admin_mutation) against the Dolev-Yao attacker, same
# discipline as formal/auth/run-tamarin.sh:
#   1. Main theories: every query must be true, except the
#      reachability witness (==> false), which must be false --
#      that proves the honest flow completes and passes are not
#      vacuous.
#   2. Every mutant (one protection removed) must falsify the query
#      named for it below.
# Usage: PROVERIF=/path/proverif ./run-proverif.sh
set -euo pipefail
export LANG="${LANG:-C.UTF-8}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVERIF="${PROVERIF:-proverif}"
OUT="${PROVERIF_OUT:-${RUNNER_TEMP:-/tmp}/proverif-track-c}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

run() { # logfile pvfile
  timeout "${PROVERIF_TIMEOUT:-600}" "$PROVERIF" "$2" > "$1" 2>&1 || true
}

expect_main() { # name pvfile
  local name="$1" log="$OUT/$1.log"
  run "$log" "$HERE/$2"
  local true_n false_n witness_false bad_false
  true_n="$(grep -c '^RESULT .* is true\.' "$log" || true)"
  false_n="$(grep -c '^RESULT .* is false\.' "$log" || true)"
  witness_false="$(grep -c '^RESULT .*==> false is false\.' "$log" || true)"
  bad_false=$((false_n - witness_false))
  if [ "$true_n" -gt 0 ] && [ "$witness_false" = 1 ] && [ "$bad_false" = 0 ]; then
    echo "PASS  $name: $true_n queries true, reachability witness reached." | tee -a "$SUMMARY"
    grep '^RESULT' "$log" | sed 's/^/      /' >> "$SUMMARY"
  else
    echo "FAIL  $name: $true_n true, $false_n false ($witness_false witness) (see $log)" | tee -a "$SUMMARY"
    grep -E '^RESULT|Error' "$log" | head -10 | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_falsified() { # name pvfile lhs-event rhs-event
  # A RESULT line containing both event names and ending in
  # "is false." -- variable naming in ProVerif output is not pinned.
  local name="$1" log="$OUT/$1.log" line
  run "$log" "$HERE/$2"
  line="$(grep -E '^RESULT' "$log" | grep -F "$3" | grep -F "$4" \
          | grep 'is false\.' | head -1 || true)"
  if [ -n "$line" ]; then
    echo "PASS  $name: falsified as required -> $line" | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected a false RESULT with $3 ==> $4 (see $log)" | tee -a "$SUMMARY"
    grep -E '^RESULT|Error' "$log" | head -10 | tee -a "$SUMMARY" || true
    fail=1
  fi
}

echo "== Main theories (queries true, witness reached)" | tee -a "$SUMMARY"
expect_main login_with_rout login_with_rout.pv
expect_main yubikey_admin_mutation yubikey_admin_mutation.pv

echo "== Mutants (named query must be falsified)" | tee -a "$SUMMARY"
expect_falsified mutant-login-no-pkce mutants/login_no_pkce.pv TokenIssued ClientStart
expect_falsified mutant-login-no-redirect mutants/login_no_redirect.pv CodeIssued redirectUri
expect_falsified mutant-login-no-nonce mutants/login_no_nonce.pv ClientAccept UserConsent
expect_falsified mutant-login-code-reuse mutants/login_code_reuse.pv 'inj-event(TokenIssued' 'inj-event(CodeIssued'
expect_falsified mutant-yubikey-no-origin mutants/yubikey_no_origin.pv MutationExecuted KeySigned
expect_falsified mutant-yubikey-no-uv mutants/yubikey_no_uv.pv MutationExecuted UserVerified
expect_falsified mutant-yubikey-nonce-reuse mutants/yubikey_nonce_reuse.pv 'inj-event(MutationExecuted' 'inj-event(ChallengeIssued'
expect_falsified mutant-yubikey-payload-not-bound mutants/yubikey_payload_not_bound.pv MutationExecuted KeySigned

if [ "$fail" != 0 ]; then
  echo "PROVERIF TRACK C: FAIL" | tee -a "$SUMMARY"
  exit 1
fi
echo "PROVERIF TRACK C: PASS" | tee -a "$SUMMARY"
