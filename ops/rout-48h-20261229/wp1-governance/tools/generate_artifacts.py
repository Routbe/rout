#!/usr/bin/env python3
"""Generate derived artifacts from policy/repos.json (single source of truth):
policy/repos.yaml, tests/fixtures/{compliant,drifted}.json, scorecard/SCORECARD.md.
Stdlib only. Drifted fixture = compliant + named mutations (see MUTATIONS).
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from drift_audit import expected_snapshot, load_policy  # noqa: E402


def yaml_emit(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.extend(yaml_emit(v, indent + 1))
            elif isinstance(v, list):
                lines.append(f"{pad}{k}: []")
            elif isinstance(v, dict):
                lines.append(f"{pad}{k}: {{}}")
            else:
                lines.append(f"{pad}{k}: {yaml_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)) and item:
                sub = yaml_emit(item, indent + 1)
                lines.append(f"{pad}- " + sub[0].strip())
                lines.extend(sub[1:])
            else:
                lines.append(f"{pad}- {yaml_scalar(item)}")
    return lines


def yaml_scalar(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if any(c in s for c in ":#{}[],&*?|<>=!%@`\"'") or s == "":
        return json.dumps(s)
    return s


MUTATIONS = [
    ("rout-core", "bypass actor added to main ruleset"),
    ("rout-os", "secret scanning push protection disabled"),
    ("rout-admin", "visibility public instead of private"),
    ("rout-mail", "actions can approve PR reviews"),
    ("rout-post", "tag ruleset required_signatures removed"),
    ("rout-ops", "wiki enabled + merge commits allowed"),
    ("rout-ios", "gitleaks required check missing"),
    ("rout-spec", "CODEOWNERS file missing"),
]


def drifted(policy):
    snap = {"repos": [expected_snapshot(policy, r) for r in policy["repos"]]}
    by = {r["name"]: r for r in snap["repos"]}
    by["rout-core"]["rulesets"]["main"]["bypass_actors"] = [{"actor_id": 1, "actor_type": "User"}]
    by["rout-os"]["security"]["secret_scanning_push_protection"] = "disabled"
    by["rout-admin"]["visibility"] = "public"
    by["rout-mail"]["actions"]["can_approve_pull_request_reviews"] = True
    by["rout-post"]["rulesets"]["release_tags"]["rules"]["required_signatures"] = False
    by["rout-ops"]["features"]["has_wiki"] = True
    by["rout-ops"]["merge"]["allow_merge_commit"] = True
    by["rout-ios"]["required_status_checks"].remove("gitleaks")
    by["rout-spec"]["files_present"].remove("CODEOWNERS")
    snap["_mutations"] = [f"{n}: {d}" for n, d in MUTATIONS]
    return snap


def scorecard(policy):
    d = policy["defaults"]
    lines = [
        "# Per-repo governance scorecard (generated from policy/repos.json)",
        "",
        "Attribution: ROUT / Delplanche. Canonical: Forgejo. GitHub: signed read-only mirror.",
        "Regenerate: `python3 tools/generate_artifacts.py`. Do not edit by hand.",
        "",
        "| Repo | Tier | Licence | Licence status | Visibility (recommendation) | Required checks | Environments | Score /10 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in policy["repos"]:
        lines.append(
            f"| {r['name']} | {r['trust_tier']} | {r['licence_spdx']} | {r['licence_status']} "
            f"| {r['visibility_recommendation']} | {', '.join(r['required_status_checks'])} "
            f"| {', '.join(r['environments']) or '-'} | _/10 |")
    lines += [
        "",
        "## Scoring rubric (per repo, 1 point each, evidence link required per point)",
        "",
        "1. Forgejo canonical repo exists; main + v0.1 tag hardware-signed by owner.",
        "2. GitHub mirror exists with exact policy visibility; mirror push is fast-forward/signed only.",
        "3. protect-main ruleset active, 0 bypass actors, linear + signed + PR review rules as policy.",
        "4. protect-releases tag ruleset active (v*), 0 bypass, deletion/force/update blocked, signed tags.",
        "5. Strict required status checks green on a real PR (all policy checks for this repo).",
        "6. Actions: read-only default, cannot approve PRs, selected actions, SHA-pinned, persist-credentials false, harden-runner first step.",
        "7. Secret scanning + push protection + validity + non-provider patterns enabled; gitleaks check green.",
        "8. CodeQL (code repos) / cargo-vet (Rust repos) / Scorecard checks green with published results.",
        "9. Dependabot alerts + security updates on, cooldown >= 7d in .github/dependabot.yml.",
        "10. LICENSE (policy SPDX), SECURITY.md, CODEOWNERS present on main; wiki/projects/discussions off; auto-delete branches on.",
        "",
        "A point without a dated evidence link (API output, screenshot, CI run) scores 0.",
        "NOT_CREATED is the correct state for all 13 until the ADR-000 cut gate opens.",
        "",
        f"Defaults snapshot: cooldown {d['security']['dependabot_cooldown_days']}d "
        f"(major {d['security']['dependabot_cooldown_semver_major_days']}d), "
        f"approving reviews >= {d['rulesets']['main']['rules']['pull_request']['required_approving_review_count']}, "
        "strict status checks on, squash-only merges.",
    ]
    return "\n".join(lines) + "\n"


def main():
    policy = load_policy(ROOT / "policy" / "repos.json")
    (ROOT / "policy" / "repos.yaml").write_text(
        "# Generated from policy/repos.json by tools/generate_artifacts.py - do not edit.\n"
        + "\n".join(yaml_emit(policy)) + "\n")
    compliant = {"repos": [expected_snapshot(policy, r) for r in policy["repos"]]}
    (ROOT / "tests" / "fixtures" / "compliant.json").write_text(json.dumps(compliant, indent=2) + "\n")
    (ROOT / "tests" / "fixtures" / "drifted.json").write_text(json.dumps(drifted(policy), indent=2) + "\n")
    (ROOT / "scorecard" / "SCORECARD.md").write_text(scorecard(policy))
    print("generated: policy/repos.yaml, tests/fixtures/compliant.json, "
          "tests/fixtures/drifted.json, scorecard/SCORECARD.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
