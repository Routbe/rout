#!/usr/bin/env bash
# Model-checks the FAPI 2.0 theories (formal/fapi2) with Tamarin.
#   1. RoutFapi2.spthy and RoutFapi2Refresh.spthy must verify every lemma
#      (secrecy, replay-freedom, carrier/PKCE integrity, client
#      authentication, DPoP token binding, refresh binding).
#   2. Every mutant build (one protection switched off via -D) must
#      FALSIFY the lemma named for it, which proves that lemma actually
#      guards that protection and is not vacuous.
#   3. G6/G7/G8 mutants: no code binding, no response_type check,
#      no grace, grace for any key, reuse without revocation.
#   4. MUTANT_PLAIN_DOWNGRADE re-adds the plain authorize rule that
#      per-client FAPI enforcement (db/0328) removed: no_plain_downgrade
#      and client_auth must be falsified there, proving those lemmas
#      guard the downgrade path that no longer exists in the default
#      build.
# Usage: TAMARIN=/path/tamarin-prover MAUDE_LIB=/path/to/maude-files \
#        PATH=/path/to/maude-bin:$PATH ./run-tamarin.sh
set -euo pipefail
export LANG="${LANG:-C.UTF-8}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAMARIN="${TAMARIN:-tamarin-prover}"
OUT="${TAMARIN_OUT:-${RUNNER_TEMP:-/tmp}/tamarin-fapi2}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

run() { # name logfile args...
  local name="$1" log="$2"; shift 2
  timeout "${TAMARIN_TIMEOUT:-600}" "$TAMARIN" "$@" > "$log" 2>&1 || true
}

expect_all_verified() { # name theory defines...
  local name="$1" theory="$2" log="$OUT/$1.log"; shift 2
  run "$name" "$log" "$@" --prove "$HERE/$theory"
  local verified falsified
  verified="$(grep -cE ': verified \(' "$log" || true)"
  falsified="$(grep -cE ': falsified' "$log" || true)"
  if [ "$falsified" = 0 ] && [ "$verified" -gt 0 ] \
     && grep -q "summary of summaries" "$log"; then
    echo "PASS  $name: $verified lemmas verified, 0 falsified." | tee -a "$SUMMARY"
    grep -E ': verified \(' "$log" | sed 's/^ */      /' >> "$SUMMARY"
  else
    echo "FAIL  $name: $verified verified, $falsified falsified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_falsified() { # name lemma defines...
  local name="$1" lemma="$2"; shift 2
  local log="$OUT/$name.log"
  run "$name" "$log" "$@" --prove="$lemma" "$HERE/RoutFapi2.spthy"
  if grep -qE "^  $lemma \(all-traces\): falsified" "$log"; then
    echo "PASS  $name: $lemma falsified as required." | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected $lemma falsified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_falsified_in() { # name theory lemma defines...
  local name="$1" theory="$2" lemma="$3"; shift 3
  local log="$OUT/$name.log"
  run "$name" "$log" "$@" --prove="$lemma" "$HERE/$theory"
  if grep -qE "^  $lemma \((all|exists)-traces?\): falsified" "$log"; then
    echo "PASS  $name: $lemma falsified as required." | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected $lemma falsified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

expect_verified() { # name lemma defines...
  local name="$1" lemma="$2"; shift 2
  local log="$OUT/$name.log"
  run "$name" "$log" "$@" --prove="$lemma" "$HERE/RoutFapi2.spthy"
  if grep -qE "^  $lemma \(all-traces\): verified" "$log"; then
    echo "PASS  $name: $lemma verified as required." | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected $lemma verified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

echo "== Main theories (every lemma must verify)" | tee -a "$SUMMARY"
expect_all_verified RoutFapi2 RoutFapi2.spthy -D=VARIANT_SEALED_SIGNED
expect_all_verified RoutFapi2Refresh RoutFapi2Refresh.spthy
expect_all_verified RoutFapi2Grace RoutFapi2Grace.spthy

echo "== Mutants (named lemma must be falsified)" | tee -a "$SUMMARY"
# No atomic jti claims / persistent PAR record: JAR object replays.
expect_falsified mutant-no-replay-claim jar_replay_free -D=VARIANT_SEALED_SIGNED -D=MUTANT_NO_REPLAY_CLAIM
# JAR signature not checked: forged request object is consumed.
expect_falsified mutant-no-jar-sig jar_integrity -D=VARIANT_NO_JAR_SIG
# PAR parameters readable/tamperable in the browser: forged URI consumed.
expect_falsified mutant-par-unsealed par_integrity -D=VARIANT_PAR_UNSEALED
# Resource server ignores cnf.jkt: stolen token + attacker's own proof.
expect_falsified mutant-no-dpop-binding token_binding -D=VARIANT_SEALED_SIGNED -D=MUTANT_NO_DPOP_BINDING
# Code injection: plain authorize alone keeps PKCE binding (attacker must
# copy the honest challenge); without the S256 check it breaks.
expect_verified plain-pkce-holds pkce_binding -D=VARIANT_SEALED_SIGNED -D=MUTANT_PLAIN_DOWNGRADE
expect_falsified mutant-no-pkce pkce_binding -D=VARIANT_SEALED_SIGNED -D=MUTANT_PLAIN_DOWNGRADE -D=MUTANT_NO_PKCE
# Downgrade regression witness: re-adding plain authorize for the FAPI
# client (copied challenge/nonce/state + attacker's own account consent
# = code injection into the honest client session) must break both the
# carrier lemma and client authentication.  In the default build that
# rule does not exist; see README.md.
expect_falsified mutant-plain-downgrade no_plain_downgrade -D=VARIANT_SEALED_SIGNED -D=MUTANT_PLAIN_DOWNGRADE
expect_falsified mutant-plain-downgrade-client-auth client_auth -D=VARIANT_SEALED_SIGNED -D=MUTANT_PLAIN_DOWNGRADE
# G6: /token ignores dpop_jkt stored with the code -> wrong key redeems.
expect_falsified mutant-no-code-binding code_binding -D=VARIANT_SEALED_SIGNED -D=MUTANT_NO_CODE_BINDING
# G7: response_type not enforced server-side -> hybrid mints a code.
expect_falsified mutant-response-type response_type_code_only -D=VARIANT_SEALED_SIGNED -D=MUTANT_RESPONSE_TYPE
# G8: no retry-grace -> lost-response retry cannot succeed.
expect_falsified_in mutant-no-grace RoutFapi2Grace.spthy executable_grace_retry -D=MUTANT_NO_GRACE
# G8: grace accepted from any key -> stolen token without bound key wins.
expect_falsified_in mutant-grace-any-key RoutFapi2Grace.spthy grace_same_key -D=MUTANT_GRACE_ANY_KEY
# G8: reuse returns successor instead of revoking the family.
expect_falsified_in mutant-no-reuse-revoke RoutFapi2Grace.spthy reuse_revokes_family -D=MUTANT_NO_REUSE_REVOKE

if [ "$fail" != 0 ]; then
  echo "TAMARIN FAPI2: FAIL" | tee -a "$SUMMARY"
  exit 1
fi
echo "TAMARIN FAPI2: PASS" | tee -a "$SUMMARY"
