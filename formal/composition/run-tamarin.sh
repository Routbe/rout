#!/usr/bin/env bash
# Model-checks the cross-protocol composition theory
# (formal/composition/RoutComposition.spthy) with Tamarin.
#   1. The default build (current code + the specified G6 dpop_jkt
#      and S1 device-bound-session interfaces) must verify every
#      lemma against the Dolev-Yao attacker with explicit
#      partial-compromise rules.
#   2. Every mutant build (one protection switched off via -D,
#      modelled as an added bypass rule) must FALSIFY the lemma
#      named for it.  MUTANT_STEPUP_UNBOUND_SCOPE is the pre-fix
#      authorize step-up binding (no scope/resource in the request
#      id) fixed in src/lib/oauth/step-up-binding.ts;
#      MUTANT_NO_G6 and MUTANT_PROOF_UNBOUND are main today and
#      become regression witnesses once the parallel G6/S1 PRs land.
# Usage: TAMARIN=/path/tamarin-prover MAUDE_LIB=/path/to/maude-files \
#        PATH=/path/to/maude-bin:$PATH ./run-tamarin.sh
set -euo pipefail
export LANG="${LANG:-C.UTF-8}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAMARIN="${TAMARIN:-tamarin-prover}"
OUT="${TAMARIN_OUT:-${RUNNER_TEMP:-/tmp}/tamarin-composition}"
rm -rf "$OUT" && mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"
fail=0

run() { # logfile args...
  local log="$1"; shift
  # Optional proof-search heuristic (ranking only; never a bound,
  # restriction or model change).  Unset = Tamarin default 's'.
  local heur=()
  if [ -n "${TAMARIN_HEURISTIC:-}" ]; then
    heur+=("--heuristic=$TAMARIN_HEURISTIC")
  fi
  # Proof oracle for the three revocation shards only (set by
  # expect_lemmas below; TAMARIN_ORACLE=0 disables for A/B runs).
  # The oracle (RoutComposition.oracle, awk) only orders the open
  # proof goals Tamarin presents -- original lemma nodes first,
  # generated state-reproduction premises last -- and returns every
  # goal index, so it prunes no branch and is soundness-identical
  # to the default heuristic: no rule, restriction, lemma statement
  # or attacker capability changes, and Tamarin still checks every
  # proof step.  Mutant falsification shards never use it.
  if [ "${USE_ORACLE:-0}" = 1 ] && [ "${TAMARIN_ORACLE:-1}" != 0 ]; then
    heur=("--heuristic=o" "--oraclename=$HERE/RoutComposition.oracle")
    # Tamarin 1.12.0 echoes every oracle call (input goals +
    # output ranking) to stdout and --quiet does not suppress it;
    # unfiltered that is ~100 KB/s of log.  Drop the oracle-call
    # blocks, keep everything else (summary lines included).
    timeout "${TAMARIN_TIMEOUT:-1800}" "$TAMARIN" "${heur[@]}" "$@" 2>&1 \
      | awk '/^>>>>+ START INPUT/ {skip=1} !skip {print} \
             /^>>>>+ END Oracle call/ {skip=0}' > "$log" || true
    return
  fi
  timeout "${TAMARIN_TIMEOUT:-1800}" "$TAMARIN" "${heur[@]}" "$@" > "$log" 2>&1 || true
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

expect_falsified() { # name lemma define
  local name="$1" lemma="$2" define="$3"
  local log="$OUT/$name.log" theory="$HERE/RoutComposition.spthy"
  USE_ORACLE=0  # mutants keep the default heuristic, always
  if [ "$name" = mutant-no-revocation-rs ]; then
    theory="$OUT/fapi-only.spthy"
    python3 "$HERE/make-subtheory.py" fapi "$HERE/RoutComposition.spthy" "$theory"
  fi
  run "$log" -D="$define" --prove="$lemma" "$theory"
  if grep -qE "^  $lemma \(all-traces\): falsified" "$log"; then
    echo "PASS  $name: $lemma falsified as required." | tee -a "$SUMMARY"
  else
    echo "FAIL  $name: expected $lemma falsified (see $log)" | tee -a "$SUMMARY"
    grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
    fail=1
  fi
}

# Optional shard filter (CI runs shards in parallel; no argument
# runs everything sequentially): main-sources, main-auth, main-fapi,
# main-revocation, or a mutant name below.
SHARD="${1:-all}"
want() { [ "$SHARD" = all ] || [ "$SHARD" = "$1" ]; }

expect_lemmas() { # shard lemma...
  local shard="$1"; shift
  local log="$OUT/$shard.log" args=() lemma theory="$HERE/RoutComposition.spthy"
  # Revocation / executable_fapi / refresh_single_use lemmas run
  # on a subsystem projection of the same theory (full-theory
  # saturation OOMs the CI runner); see make-subtheory.py and
  # README.md.  Lemma statements are unchanged.
  USE_ORACLE=0
  case "$shard" in
    main-no_sudo_after_session_revoke)
      USE_ORACLE=1
      theory="$OUT/auth3-only.spthy"
      python3 "$HERE/make-subtheory.py" auth3 "$HERE/RoutComposition.spthy" "$theory" ;;
    main-no_proof_after_credential_revoke)
      USE_ORACLE=1
      theory="$OUT/cred-only.spthy"
      python3 "$HERE/make-subtheory.py" cred "$HERE/RoutComposition.spthy" "$theory" ;;
    main-no_rs_after_family_revoke)
      USE_ORACLE=1
      theory="$OUT/fapi2-only.spthy"
      python3 "$HERE/make-subtheory.py" fapi2 "$HERE/RoutComposition.spthy" "$theory" ;;
    main-executable_rs_revocation)
      USE_ORACLE=1
      theory="$OUT/fapi3-only.spthy"
      python3 "$HERE/make-subtheory.py" fapi3 "$HERE/RoutComposition.spthy" "$theory" ;;
    main-executable_fapi|main-refresh_single_use)
      theory="$OUT/fapi-only.spthy"
      python3 "$HERE/make-subtheory.py" fapi "$HERE/RoutComposition.spthy" "$theory" ;;
  esac
  for lemma in "$@"; do args+=("--prove=$lemma"); done
  run "$log" "${args[@]}" "$theory"
  for lemma in "$@"; do
    if grep -qE "^  $lemma \((all-traces|exists-trace)\): verified" "$log"; then
      echo "PASS  main: $lemma verified." | tee -a "$SUMMARY"
    else
      echo "FAIL  main: $lemma not verified (see $log)" | tee -a "$SUMMARY"
      grep -E ': (verified|falsified)' "$log" | tee -a "$SUMMARY" || true
      fail=1
    fi
  done
}

MAIN_LEMMAS="session_state_sources par_record_sources \
  stepup_verified_sources code_record_sources consent_state_sources \
  family_state_sources token_record_sources refresh_record_sources \
  client_held_sources client_refresh_sources browser_proof_sources \
  executable_auth executable_fapi executable_opaque_and_refresh \
  secrecy_password secrecy_device_key secrecy_prf_cred \
  sudo_traces_to_passkey proof_session_binding proof_single_exchange \
  sudo_accept_needs_device prf_purpose_separation opaque_session_method \
  stepup_scope_binding code_traces_to_stepup code_dpop_binding \
  token_binding refresh_single_use dpop_proof_single_use \
  jar_single_use no_sudo_after_session_revoke \
  no_proof_after_credential_revoke no_rs_after_family_revoke"
if want main-sources; then
  echo "== Main theory: sources lemmas" | tee -a "$SUMMARY"
  expect_lemmas main-sources session_state_sources par_record_sources \
    stepup_verified_sources code_record_sources consent_state_sources \
    family_state_sources token_record_sources refresh_record_sources \
    client_held_sources client_refresh_sources browser_proof_sources \
    credential_state_sources sudo_token_sources mint_request_sources \
    sudo_request_sources device_proof_sources request_sources \
    dpop_proof_sources rs_request_sources \
    session_bound_once credential_registered_once family_created_once
fi
for lemma in $MAIN_LEMMAS; do
  case "$lemma" in *_sources) continue;; esac
  if want "$lemma"; then
    echo "== Main theory: $lemma" | tee -a "$SUMMARY"
    # The [reuse] helper lemmas are assumptions for later lemmas in
    # Tamarin, so prove each helper in the same shard (same
    # projection) as the revocation lemma that relies on it;
    # otherwise it would be assumed without ever being proved.
    case "$lemma" in
      no_sudo_after_session_revoke)
        expect_lemmas "main-$lemma" sudo_accept_traces_session \
          session_bound_once session_used_not_after_revoke \
          session_used_for_created sudo_accept_used \
          sudo_accept_not_after_revoke \
          sudo_accept_for_created session_revoked_for_created \
          sudo_accept_for session_revoked_for "$lemma" \
          executable_sudo_revocation ;;
      no_proof_after_credential_revoke)
        expect_lemmas "main-$lemma" credential_registered_once \
          proof_not_after_revoke proof_for_registered \
          credential_revoked_for_registered proof_granted_for \
          credential_revoked_for credential_registered_for_once \
          "$lemma" executable_proof_revocation ;;
      no_rs_after_family_revoke)
        expect_lemmas "main-$lemma" rs_accept_traces_family \
          family_created_once family_used_not_after_revoke \
          family_used_for_created \
          rs_accept_used rs_accept_not_after_revoke \
          rs_accept_for_created family_revoked_for_created \
          rs_accept_for family_revoked_for "$lemma"
        expect_lemmas "main-executable_rs_revocation" \
          executable_rs_revocation ;;
      *)
        expect_lemmas "main-$lemma" "$lemma" ;;
    esac
  fi
done

echo "== Mutants (named lemma must be falsified)" | tee -a "$SUMMARY"
# Pre-fix authorize step-up binding: scope/resource not in the
# request id, verified proof reused for a wider grant.
if want mutant-stepup-unbound-scope; then
expect_falsified mutant-stepup-unbound-scope stepup_scope_binding MUTANT_STEPUP_UNBOUND_SCOPE
fi
# Current main (pre-G6): code redeemable by any DPoP key.
if want mutant-no-g6; then
expect_falsified mutant-no-g6 code_dpop_binding MUTANT_NO_G6
fi
# Current main (pre-S1 proof binding): copied proof mints sudo in
# another session, e.g. one opened with a compromised password.
if want mutant-proof-unbound; then
expect_falsified mutant-proof-unbound proof_session_binding MUTANT_PROOF_UNBOUND
fi
# Pre-S1 bearer cookie: stolen session+sudo token, no device.
if want mutant-no-device-binding; then
expect_falsified mutant-no-device-binding sudo_accept_needs_device MUTANT_NO_DEVICE_BINDING
fi
# Stateless accepts: revocation does not reach sudo / resource server.
if want mutant-no-revocation-sudo; then
expect_falsified mutant-no-revocation-sudo no_sudo_after_session_revoke MUTANT_NO_REVOCATION
fi
if want mutant-no-revocation-rs; then
expect_falsified mutant-no-revocation-rs no_rs_after_family_revoke MUTANT_NO_REVOCATION
fi
# First-factor downgrade: OPAQUE session mints sudo, no passkey.
if want mutant-opaque-sudo; then
expect_falsified mutant-opaque-sudo sudo_traces_to_passkey MUTANT_OPAQUE_SUDO
fi
# Purpose confusion: PRF output accepted as a step-up proof.
if want mutant-prf-as-proof; then
expect_falsified mutant-prf-as-proof sudo_traces_to_passkey MUTANT_PRF_AS_PROOF
fi

if [ "$fail" != 0 ]; then
  echo "TAMARIN COMPOSITION: FAIL" | tee -a "$SUMMARY"
  exit 1
fi
echo "TAMARIN COMPOSITION: PASS" | tee -a "$SUMMARY"
