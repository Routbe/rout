#!/usr/bin/env python3
"""Validate Phase A / Phase B governance split. Stdlib only.

Exit 0 = valid, 1 = violations printed, 2 = unreadable.
Invariants both phases: 13 ADR-000 repos, attribution ROUT / Delplanche,
canonical Forgejo, create_repos_now false, bypass_actors [], deletion +
non_fast_forward + linear history + required signatures true, strict status
checks, squash-only, CodeQL/cargo-vet/gitleaks required where applicable.
Phase A (solo): required_approving_review_count == 0, code-owner and
last-push approval false (self-approval deadlock removal, nothing else).
Phase B (multi): count >= 1, code-owner and last-push approval true.
The two phases may differ ONLY in pull_request review fields + phase metadata.
"""
import copy
import json
import sys
from pathlib import Path

EXPECTED = ["rout-spec", "rout-tcb", "rout-core", "rout-os", "rout-admin",
            "rout-connectors", "rout-mail", "rout-post", "rout-web-public",
            "rout-desktop", "rout-ios", "rout-android", "rout-ops"]


def check_common(p, label, errs):
    def req(cond, msg):
        if not cond:
            errs.append(f"{label}: {msg}")
    req(p.get("attribution") == "ROUT / Delplanche", "attribution")
    req((p.get("canonical_git") or {}).get("system") == "forgejo", "canonical forgejo")
    req((p.get("github_mirror") or {}).get("create_repos_now") is False,
        "create_repos_now false")
    req([r.get("name") for r in p.get("repos", [])] == EXPECTED, "exact 13 repos in order")
    req((p.get("phase") or {}).get("repo_count") == 13, "phase repo_count 13")
    d = p.get("defaults") or {}
    main = (d.get("rulesets") or {}).get("main") or {}
    req(main.get("bypass_actors") == [], "bypass_actors empty")
    req(main.get("enforcement") == "active", "ruleset active")
    rules = main.get("rules") or {}
    for k in ("deletion", "non_fast_forward", "required_linear_history",
              "required_signatures"):
        req(rules.get(k) is True, f"rules.{k} true")
    req((rules.get("required_status_checks") or {}).get(
        "strict_required_status_checks_policy") is True, "strict status checks")
    req((rules.get("code_scanning") or {}).get("tool") == "CodeQL", "CodeQL rule")
    sec = d.get("security") or {}
    req("cargo_vet" in sec and "tier0_zero" in str(sec["cargo_vet"]), "cargo-vet tier0 zero")
    req(str(sec.get("gitleaks", "")).startswith("required"), "gitleaks required")
    req(str(sec.get("codeql_default_setup_or_advanced", "")).startswith("required"),
        "codeql required")
    for r in p.get("repos", []):
        checks = r.get("required_status_checks") or []
        for c in ("governance", "gitleaks", "scorecard", "licence"):
            req(c in checks, f"{r.get('name')} missing check {c}")
        if "rust" in (r.get("languages") or []):
            for c in ("codeql", "cargo-vet", "tests"):
                req(c in checks, f"{r.get('name')} missing rust check {c}")
    return (rules.get("pull_request") or {})


def validate(a, b):
    errs = []
    pra = check_common(a, "phase-a", errs)
    prb = check_common(b, "phase-b", errs)
    if pra.get("required_approving_review_count") != 0:
        errs.append("phase-a: required_approving_review_count must be 0")
    if pra.get("require_code_owner_review") is not False:
        errs.append("phase-a: require_code_owner_review must be false")
    if pra.get("require_last_push_approval") is not False:
        errs.append("phase-a: require_last_push_approval must be false")
    if (prb.get("required_approving_review_count") or 0) < 1:
        errs.append("phase-b: required_approving_review_count must be >= 1")
    if prb.get("require_code_owner_review") is not True:
        errs.append("phase-b: require_code_owner_review must be true")
    if prb.get("require_last_push_approval") is not True:
        errs.append("phase-b: require_last_push_approval must be true")
    for label, pr in (("phase-a", pra), ("phase-b", prb)):
        if pr.get("allowed_merge_methods") != ["squash"]:
            errs.append(f"{label}: squash only")
        if pr.get("required_review_thread_resolution") is not True:
            errs.append(f"{label}: thread resolution required")
    # Phases differ only in review fields + phase/policy_version metadata.
    aa, bb = copy.deepcopy(a), copy.deepcopy(b)
    for p in (aa, bb):
        p.pop("phase", None)
        p.pop("policy_version", None)
        p["defaults"]["rulesets"]["main"]["rules"]["pull_request"] = {}
    if aa != bb:
        errs.append("phases differ outside pull_request review fields/metadata")
    return errs


def main(argv):
    here = Path(__file__).parent
    try:
        a = json.loads((here / "phase-a-solo-sovereign.json").read_text())
        b = json.loads((here / "phase-b-multi-maintainer.json").read_text())
    except Exception as exc:  # noqa: BLE001
        print(f"unreadable: {exc}")
        return 2
    errs = validate(a, b)
    if errs:
        print("\n".join(errs))
        return 1
    print("PASS phase-a solo-sovereign (reviews=0, no bypass, signed+linear+strict CI)")
    print("PASS phase-b multi-maintainer (reviews>=1, codeowner, last-push)")
    print("PASS phases differ only in review fields; 13 repos both")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
