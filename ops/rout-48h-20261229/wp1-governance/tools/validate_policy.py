#!/usr/bin/env python3
"""Validate policy/repos.json against ADR-000 governance invariants.

Stdlib only. Exit 0 = valid, 1 = violations (each printed), 2 = unreadable.
"""
import json
import sys
from pathlib import Path

EXPECTED = ["rout-spec", "rout-tcb", "rout-core", "rout-os", "rout-admin",
            "rout-connectors", "rout-mail", "rout-post", "rout-web-public",
            "rout-desktop", "rout-ios", "rout-android", "rout-ops"]
LICENCES = {"CC0-1.0", "MPL-2.0", "AGPL-3.0-only"}
VISIBILITIES = {"public", "private", "private-until-audit-then-public"}


def validate(policy):
    errs = []

    def req(cond, msg):
        if not cond:
            errs.append(msg)

    req(policy.get("attribution") == "ROUT / Delplanche", "attribution must be ROUT / Delplanche")
    req((policy.get("canonical_git") or {}).get("system") == "forgejo", "canonical git must be forgejo")
    gh = policy.get("github_mirror") or {}
    req(gh.get("org") == "Routbe", "github mirror org must be Routbe")
    req(gh.get("create_repos_now") is False, "create_repos_now must be false (0 empty repos)")
    d = policy.get("defaults") or {}
    req(d.get("default_branch") == "main", "default_branch must be main")
    f = d.get("features") or {}
    for k in ("has_wiki", "has_projects", "has_discussions", "has_downloads"):
        req(f.get(k) is False, f"features.{k} must be false")
    m = d.get("merge") or {}
    req(m.get("allow_squash_merge") is True, "squash merge must be allowed")
    for k in ("allow_merge_commit", "allow_rebase_merge", "allow_auto_merge"):
        req(m.get(k) is False, f"merge.{k} must be false")
    req(m.get("delete_branch_on_merge") is True, "delete_branch_on_merge must be true")
    rs = d.get("rulesets") or {}
    main = rs.get("main") or {}
    req(main.get("enforcement") == "active", "main ruleset enforcement active")
    req(main.get("bypass_actors") == [], "main ruleset bypass_actors must be empty")
    req(main.get("include") == ["refs/heads/main"], "main ruleset must include refs/heads/main")
    mr = main.get("rules") or {}
    for k in ("deletion", "non_fast_forward", "required_linear_history", "required_signatures"):
        req(mr.get(k) is True, f"main rules.{k} must be true")
    pr = mr.get("pull_request") or {}
    req((pr.get("required_approving_review_count") or 0) >= 1, "approving reviews >= 1")
    for k in ("dismiss_stale_reviews_on_push", "require_code_owner_review",
              "require_last_push_approval", "required_review_thread_resolution"):
        req(pr.get(k) is True, f"pull_request.{k} must be true")
    req(pr.get("allowed_merge_methods") == ["squash"], "allowed_merge_methods must be [squash]")
    sc = mr.get("required_status_checks") or {}
    req(sc.get("strict_required_status_checks_policy") is True, "strict status checks must be true")
    tags = rs.get("release_tags") or {}
    req(tags.get("enforcement") == "active", "tag ruleset enforcement active")
    req(tags.get("bypass_actors") == [], "tag ruleset bypass_actors must be empty")
    req(tags.get("include") == ["refs/tags/v*"], "tag ruleset must include refs/tags/v*")
    tr = tags.get("rules") or {}
    for k in ("deletion", "non_fast_forward", "update", "required_signatures"):
        req(tr.get(k) is True, f"tag rules.{k} must be true")
    a = d.get("actions") or {}
    req(a.get("default_workflow_permissions") == "read", "actions default permissions read")
    req(a.get("can_approve_pull_request_reviews") is False, "actions must not approve PRs")
    req(a.get("allowed_actions") == "selected", "allowed_actions must be selected")
    wr = a.get("workflow_requirements") or {}
    req(wr.get("pin_actions_to_full_commit_sha") is True, "SHA pinning required")
    req(wr.get("persist_credentials") is False, "persist-credentials must be false")
    req(wr.get("harden_runner_first_step") is True, "harden-runner first step required")
    req(wr.get("pull_request_target_forbidden") is True, "pull_request_target forbidden")
    oidc = wr.get("oidc") or {}
    req(oidc.get("long_lived_cloud_keys_forbidden") is True, "long-lived cloud keys forbidden")
    s = d.get("security") or {}
    for k in ("secret_scanning", "secret_scanning_push_protection",
              "secret_scanning_validity_checks", "secret_scanning_non_provider_patterns",
              "dependabot_alerts", "dependabot_security_updates",
              "private_vulnerability_reporting"):
        req(s.get(k) == "enabled", f"security.{k} must be enabled")
    req((s.get("dependabot_cooldown_days") or 0) >= 7, "dependabot cooldown >= 7 days")
    for fname in ("LICENSE", "SECURITY.md", "CODEOWNERS"):
        req(fname in (d.get("required_files") or []), f"required_files missing {fname}")

    repos = policy.get("repos") or []
    names = [r.get("name") for r in repos]
    req(names == EXPECTED, f"repos must be exactly the ADR-000 13 in order, got {names}")
    req(len(set(names)) == len(names), "repo names must be unique")
    for r in repos:
        n = r.get("name")
        req(r.get("licence_spdx") in LICENCES, f"{n}: licence_spdx not in allowlist")
        req(r.get("visibility_recommendation") in VISIBILITIES, f"{n}: bad visibility")
        req(bool(r.get("visibility_rationale")), f"{n}: visibility_rationale required")
        req(bool(r.get("purpose")), f"{n}: purpose required")
        checks = r.get("required_status_checks") or []
        for c in ("governance", "gitleaks", "scorecard", "licence"):
            req(c in checks, f"{n}: required check {c} missing")
        langs = r.get("languages") or []
        if "rust" in langs:
            req("cargo-vet" in checks, f"{n}: rust repo needs cargo-vet check")
        if set(langs) & {"rust", "typescript", "swift", "kotlin", "html", "hcl"}:
            req("codeql" in checks, f"{n}: code repo needs codeql check")
        if n == "rout-core":
            req(r.get("licence_spdx") == "MPL-2.0", "rout-core licence settled MPL-2.0")
        if n == "rout-spec":
            req(r.get("licence_spdx") == "CC0-1.0", "rout-spec licence settled CC0-1.0")
            req("tests" not in checks, "rout-spec is zero-code, no tests check")
        if n in ("rout-admin", "rout-ops"):
            req(r.get("visibility_recommendation") == "private", f"{n} must stay private")
    return errs


def main(argv):
    path = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent / "policy" / "repos.json"
    try:
        policy = json.loads(path.read_text())
    except Exception as e:
        print(f"UNREADABLE {path}: {e}")
        return 2
    errs = validate(policy)
    if errs:
        for e in errs:
            print(f"FAIL {e}")
        print(f"{len(errs)} violation(s)")
        return 1
    print(f"PASS policy valid: {len(policy['repos'])} repos, 0 violations")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
