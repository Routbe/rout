#!/usr/bin/env python3
"""Project RoutComposition.spthy onto a subsystem for the lemmas
whose full-theory saturation exhausts CI runner memory
(revocation + executable_fapi + refresh_single_use).  Same lemma statements, same
rules for the subsystem under test; unrelated protocol sections
and the lemmas that reference them are cut.  Cross-protocol
lemmas always run on the full theory.  See README.md."""
import pathlib, re, sys

mode, src, dst = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
s = src.read_text()
COMP = "/* --------------------------------------------------------- compromise */"
FAPI = "/* ------------------------------------- FAPI2 + G6 + authorize step-up */"

def cut(s, a, b):
    i, j = s.index(a), s.index(b)
    return s[:i] + s[j:]

def drop(s, names):
    for lem in names:
        s = re.sub(r"lemma " + lem + r"(?: \[[^\]]*\])?:\n(?:.*\n)*?\n", "", s, count=1)
    return s

if mode == "auth":
    s = drop(cut(s, FAPI, COMP), [
        "stepup_scope_binding", "code_traces_to_stepup", "code_dpop_binding",
        "token_binding", "no_rs_after_family_revoke", "refresh_single_use",
        "dpop_proof_single_use", "jar_single_use", "executable_fapi",
        "executable_opaque_and_refresh", "par_record_sources",
        "stepup_verified_sources", "code_record_sources",
        "consent_state_sources", "family_state_sources",
        "token_record_sources", "refresh_record_sources",
        "client_held_sources", "client_refresh_sources",
        "rs_accept_traces_family", "dpop_proof_sources",
        "rs_request_sources", "family_created_once"])
elif mode == "auth2":
    # passkey + sudo + session revocation only (opaque/prf cut too)
    s = drop(cut(s, FAPI, COMP), [
        "stepup_scope_binding", "code_traces_to_stepup", "code_dpop_binding",
        "token_binding", "no_rs_after_family_revoke", "refresh_single_use",
        "dpop_proof_single_use", "jar_single_use", "executable_fapi",
        "executable_opaque_and_refresh", "par_record_sources",
        "stepup_verified_sources", "code_record_sources",
        "consent_state_sources", "family_state_sources",
        "token_record_sources", "refresh_record_sources",
        "client_held_sources", "client_refresh_sources",
        "rs_accept_traces_family", "dpop_proof_sources",
        "rs_request_sources", "family_created_once"])
    s = cut(s, "/* ------------------------------------------------------------- OPAQUE */",
            "/* ------------------------------------------- passkey proof + session */")
    s = cut(s, "/* ---------------------------------------------------------------- PRF */",
            "/* --------------------------------------------------------------- sudo */")
    s = drop(s, ["secrecy_password", "secrecy_prf_cred",
                 "prf_purpose_separation", "opaque_session_method"])
elif mode == "fapi":
    s = cut(s, "/* ------------------------------------------------------------- OPAQUE */",
            "/* ------------------------------------------- passkey proof + session */")
    s = cut(s, "/* ---------------------------------------------------------------- PRF */", FAPI)
    s = drop(s, [
        "secrecy_password", "secrecy_prf_cred", "sudo_traces_to_passkey",
        "proof_session_binding", "proof_single_exchange",
        "sudo_accept_needs_device", "no_sudo_after_session_revoke",
        "prf_purpose_separation", "opaque_session_method", "executable_auth",
        "executable_opaque_and_refresh", "sudo_accept_traces_session",
        "browser_proof_sources", "sudo_token_sources",
        "mint_request_sources", "sudo_request_sources",
        "device_proof_sources", "request_sources",
        "session_bound_once"])
else:
    raise SystemExit(f"unknown mode {mode}")
dst.write_text(s)
