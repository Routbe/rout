#!/usr/bin/env python3
"""Project RoutComposition.spthy onto a subsystem for the lemmas
whose full-theory saturation exhausts CI runner memory
(revocation + executable_fapi + refresh_single_use).  Same lemma
statements, same rules for the subsystem under test; unrelated
protocol sections and the lemmas that reference them are cut.
Cross-protocol lemmas always run on the full theory.  See
README.md, including the wave-2 projection monotonicity notes
for auth3/cred/fapi2: every additionally cut rule either cannot
produce the target lemma's state/accept/revoke facts, or only
consumes state (removing it adds traces, never removes an
attack), or reveals values with no consumer in the projection.
"""
import pathlib, re, sys

mode, src, dst = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
s = src.read_text()
COMP = "/* --------------------------------------------------------- compromise */"
FAPI = "/* ------------------------------------- FAPI2 + G6 + authorize step-up */"
SOURCES = "/* Sources lemmas:"

def cut(s, a, b):
    i, j = s.index(a), s.index(b)
    return s[:i] + s[j:]

def drop(s, names):
    for lem in names:
        s = re.sub(r"lemma " + lem + r"(?: \[[^\]]*\])?:\n(?:.*\n)*?\n", "", s, count=1)
    return s

def cut_rule(s, name):
    # One rule block: "rule Name:" up to the blank line after it
    # (rule blocks contain no blank lines in this theory).
    out = re.sub(r"rule " + name + r":\n(?:[^\n]+\n)+?\n", "", s, count=1)
    assert out != s, name
    return out

# Wave-4 revocation induction helpers + exists-trace sanity lemmas,
# grouped by revocation lemma.  A projection keeps exactly the
# group of the revocation lemma it proves and drops the other
# groups, so no [reuse] helper is ever assumed in a projection
# without being proved in that same projection shard.
SUDO_HELPERS = [
    "session_used_not_after_revoke", "session_used_for_created",
    "sudo_accept_used", "sudo_accept_not_after_revoke",
    "sudo_accept_for_created",
    "session_revoked_for_created", "sudo_accept_for",
    "session_revoked_for", "executable_sudo_revocation"]
PROOF_HELPERS = [
    "proof_not_after_revoke", "proof_for_registered",
    "credential_revoked_for_registered", "proof_granted_for",
    "credential_revoked_for", "credential_registered_for_once",
    "executable_proof_revocation"]
RS_HELPERS = [
    "family_used_not_after_revoke", "family_used_for_created",
    "rs_accept_used", "rs_accept_not_after_revoke",
    "rs_accept_for_created",
    "family_revoked_for_created", "rs_accept_for",
    "family_revoked_for", "executable_rs_revocation",
    ]

FAPI_LEMMAS = [
    "stepup_scope_binding", "code_traces_to_stepup", "code_dpop_binding",
    "token_binding", "no_rs_after_family_revoke", "refresh_single_use",
    "dpop_proof_single_use", "jar_single_use", "executable_fapi",
    "executable_opaque_and_refresh", "par_record_sources",
    "stepup_verified_sources", "code_record_sources",
    "consent_state_sources", "family_state_sources",
    "token_record_sources", "refresh_record_sources",
    "client_held_sources", "client_refresh_sources",
    "rs_accept_traces_family", "dpop_proof_sources",
    "rs_request_sources", "family_created_once"] + RS_HELPERS

def auth2(s):
    # passkey + sudo + session revocation only (opaque/prf cut too)
    s = drop(cut(s, FAPI, COMP), FAPI_LEMMAS)
    s = cut(s, "/* ------------------------------------------------------------- OPAQUE */",
            "/* ------------------------------------------- passkey proof + session */")
    s = cut(s, "/* ---------------------------------------------------------------- PRF */",
            "/* --------------------------------------------------------------- sudo */")
    return drop(s, ["secrecy_password", "secrecy_prf_cred",
                    "prf_purpose_separation", "opaque_session_method"])

def fapi(s):
    s = cut(s, "/* ------------------------------------------------------------- OPAQUE */",
            "/* ------------------------------------------- passkey proof + session */")
    s = cut(s, "/* ---------------------------------------------------------------- PRF */", FAPI)
    return drop(s, [
        "secrecy_password", "secrecy_prf_cred", "sudo_traces_to_passkey",
        "proof_session_binding", "proof_single_exchange",
        "sudo_accept_needs_device", "no_sudo_after_session_revoke",
        "prf_purpose_separation", "opaque_session_method", "executable_auth",
        "executable_opaque_and_refresh", "sudo_accept_traces_session",
        "browser_proof_sources", "sudo_token_sources",
        "mint_request_sources", "sudo_request_sources",
        "device_proof_sources", "request_sources",
        "session_bound_once"] + SUDO_HELPERS + PROOF_HELPERS)

if mode == "auth":
    s = drop(cut(s, FAPI, COMP), FAPI_LEMMAS)
elif mode == "auth2":
    s = auth2(s)
elif mode == "auth3":
    # no_sudo_after_session_revoke: auth2 minus rules that cannot
    # produce SessionState/SudoAccepted/SessionRevoked.
    # Browser/AttackerRequest only produce Request, whose
    # consumers are in cut sections / mutant rules.
    # RevokeCredential only consumes CredentialState (removing it
    # adds passkey grants, i.e. more sessions to attack with).
    # RevealPassword/RevealPrfDerived reveal values with no
    # consumer left in the projection.  RevealSession/Proof/
    # Sudo/DeviceKey stay: they are the relevant attacker.
    s = auth2(s)
    for rule in ["BrowserRequest", "AttackerRequest",
                 "RevokeCredential", "RevealPassword", "RevealPrfDerived"]:
        s = cut_rule(s, rule)
    s = drop(s, ["request_sources", "no_proof_after_credential_revoke",
                 "credential_registered_once", "secrecy_password"]
             + PROOF_HELPERS)
elif mode == "cred":
    # no_proof_after_credential_revoke: only Setup,
    # PasskeyProofGrant and RevokeCredential can produce/consume
    # CredentialState or emit ProofGranted/CredentialRevoked.
    # Sudo/session-request/compromise rules cannot produce those
    # facts; RevokeSession only consumes SessionState.
    s = auth2(s)
    s = cut(s, "/* --------------------------------------------------------------- sudo */", COMP)
    s = cut(s, COMP, SOURCES)
    for rule in ["BrowserRequest", "AttackerRequest",
                 "AttackerDeviceProof", "RevokeSession"]:
        s = cut_rule(s, rule)
    s = drop(s, [
        "executable_auth", "secrecy_device_key", "sudo_traces_to_passkey",
        "proof_session_binding", "proof_single_exchange",
        "sudo_accept_needs_device", "sudo_accept_traces_session",
        "no_sudo_after_session_revoke", "sudo_token_sources",
        "mint_request_sources", "sudo_request_sources",
        "device_proof_sources", "request_sources", "session_bound_once"]
        + SUDO_HELPERS)
elif mode == "fapi":
    s = fapi(s)
elif mode == "fapi3":
    # executable_rs_revocation exists-trace witness only.  A trace
    # of this sub-model is a trace of the full theory (every rule
    # kept here is a full-theory rule, unchanged), so the witness
    # proves the sanity lemma for the full model; no all-traces
    # lemma is ever proved on fapi3.  Cut rules are ones the
    # witness does not need (attacker requests, session/credential
    # revocation, refresh rotation/reuse) whose interleavings make
    # the backwards exists-trace search explode on fapi2, and the
    # [reuse] helpers are dropped so no assumed constraint poisons
    # the exists search.
    s = cut(fapi(s), COMP, SOURCES)
    s = drop(s, ["secrecy_device_key"])
    for rule in ["AttackerRequest", "AttackerDeviceProof",
                 "RevokeSession", "RevokeCredential",
                 "AttackerRsRequest", "RefreshRotate",
                 "RefreshReuseRevokesFamily"]:
        s = cut_rule(s, rule)
    s = drop(s, ["rs_accept_traces_family", "family_created_once"]
             + [h for h in RS_HELPERS
                if h != "executable_rs_revocation"])
elif mode == "fapi2":
    # no_rs_after_family_revoke: fapi minus compromise reveals.
    # Reveals produce Out/compromised facts whose consumers are
    # the cut auth attacker rules; the revealed values (session,
    # password, device key, PRF output) are disjoint fresh terms
    # from the code/token/family values RsAccept/FamilyRevoked
    # turn on, and DpopProof/FamilyState producers are unchanged.
    # Residual stated in README like the existing projection.
    s = cut(fapi(s), COMP, SOURCES)
    s = drop(s, ["secrecy_device_key"])
else:
    raise SystemExit(f"unknown mode {mode}")
dst.write_text(s)
