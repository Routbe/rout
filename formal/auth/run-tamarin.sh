#!/usr/bin/env bash
# Model-checks the authentication theories (formal/auth) with Tamarin.
#   1. RoutPasskeySudo.spthy (passkey assertion -> step-up proof ->
#      Sudo Mode / single-use action), RoutStepUp.spthy (factor grants
#      and general/card actions) and RoutOpaqueLogin.spthy +
#      RoutOpaqueRegister.spthy (OPAQUE login + registration gate) and
#      RoutPrf.spthy (WebAuthn PRF purpose
#      registration gate + WebAuthn PRF purpose separation) must verify
#      every lemma against the Dolev-Yao attacker with explicit
#      partial-compromise rules.
#   2. Every mutant build (one protection switched off via -D, modelled
#      as an added bypass rule) must FALSIFY the lemma named for it.
#      MUTANT_NO_SPEND_ON_MINT is the pre-fix sudo mint: it must falsify
#      proof_single_exchange, which is the regression witness for the
#      proof-spend fix in src/lib/auth/sudo.server.ts.
# Usage: TAMARIN=/path/tamarin-prover MAUDE_LIB=/path/to/maude-files \
#        PATH=/path/to/maude-bin:$PATH ./run-tamarin.sh
set -euo pipefail
export LANG="${LANG:-C.UTF-8}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAMARIN="${TAMARIN:-tamarin-prover}"
OUT="${TAMARIN_OUT:-${RUNNER_TEMP:-/tmp}/tamarin-auth}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

run() { # logfile args...
  local log="$1"; shift
  timeout "${TAMARIN_TIMEOUT:-900}" "$TAMARIN" "$@" > "$log" 2>&1 || true
}

expect_all_verified() { # name theory
  local name="$1" theory="$2" log="$OUT/$1.log"
  run "$log" --prove "$HERE/$theory"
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

expect_falsified() { # name theory lemma define
  local name="$1" theory="$2" lemma="$3" define="$4"
  local log="$OUT/$name.log"
  run "$log" -D="$define" --prove="$lemma" "$HERE/$theory"
  if grep -qE "^  $lemma \(all-traces\): falsified" "$log"; then
    echo "PASS  $name: $lemma falsified as required." | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected $lemma falsified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

echo "== Main theories (every lemma must verify)" | tee -a "$SUMMARY"
expect_all_verified RoutPasskeySudo RoutPasskeySudo.spthy
expect_all_verified RoutStepUp RoutStepUp.spthy
expect_all_verified RoutOpaqueLogin RoutOpaqueLogin.spthy
expect_all_verified RoutOpaqueRegister RoutOpaqueRegister.spthy
expect_all_verified RoutPrf RoutPrf.spthy

echo "== Mutants (named lemma must be falsified)" | tee -a "$SUMMARY"
# Pre-fix sudo mint (proof id not spent): mint + single-use, double mint.
expect_falsified mutant-no-spend-on-mint RoutPasskeySudo.spthy proof_single_exchange MUTANT_NO_SPEND_ON_MINT
# Origin/RP check removed: phishing relay grants a proof.
expect_falsified mutant-no-origin RoutPasskeySudo.spthy assertion_origin_binding MUTANT_NO_ORIGIN
# UV check removed: presence-only assertion grants a proof.
expect_falsified mutant-no-uv RoutPasskeySudo.spthy assertion_uv_required MUTANT_NO_UV
# Challenge never consumed: assertion replay.
expect_falsified mutant-challenge-replay RoutPasskeySudo.spthy challenge_single_use MUTANT_CHALLENGE_REPLAY
# E-mail fallback despite strong factor: downgrade to general action.
expect_falsified mutant-email-downgrade RoutStepUp.spthy no_email_downgrade MUTANT_EMAIL_DOWNGRADE
# TOTP/card proof opens sudo.
expect_falsified mutant-sudo-weak-method RoutPasskeySudo.spthy sudo_passkey_only MUTANT_SUDO_WEAK_METHOD
# Sudo token accepted in another session.
expect_falsified mutant-no-session-binding RoutPasskeySudo.spthy sudo_session_binding MUTANT_NO_SESSION_BINDING
# KE3 replay: handshake state not claimed once.
expect_falsified mutant-ke3-replay RoutOpaqueLogin.spthy handshake_single_grant MUTANT_KE3_REPLAY
# OPAQUE registration store without passkey proof gate: record replaced.
expect_falsified mutant-no-registration-gate RoutOpaqueRegister.spthy record_replacement_gate MUTANT_NO_REGISTRATION_GATE
# KE2 server signature/pin not checked: fake server with leaked envelope accepted.
expect_falsified mutant-no-ke2-mac RoutOpaqueLogin.spthy client_accept_traces_to_server MUTANT_NO_KE2_MAC
# One PRF salt for every purpose: purpose outputs collapse.
expect_falsified mutant-prf-same-salt RoutPrf.spthy prf_purpose_separation MUTANT_PRF_SAME_SALT
# PoW challenge reusable.
expect_falsified mutant-pow-replay RoutOpaqueLogin.spthy pow_single_use MUTANT_POW_REPLAY

if [ "$fail" != 0 ]; then
  echo "TAMARIN AUTH: FAIL" | tee -a "$SUMMARY"
  exit 1
fi
echo "TAMARIN AUTH: PASS" | tee -a "$SUMMARY"
