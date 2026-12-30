#!/usr/bin/env python3
"""Independent drift audit: policy/repos.json vs a normalized snapshot.

Modes:
  --offline [--fixture FILE]   audit a fixture snapshot (default: compliant fixture)
  --self-test                  offline self-test: compliant=0 drift, drifted=known drift
  --github-api                 read-only GETs to api.github.com for policy repos only.
                               Token from env GITHUB_TOKEN; never printed, never logged.
                               Missing repos report NOT_CREATED (expected pre-cut), not drift.

Normalized snapshot shape (per repo):
  {"name": str, "exists": bool, "visibility": str, "default_branch": str,
   "features": {...}, "merge": {...},
   "rulesets": {"main": {...policy shape...}, "release_tags": {...}},
   "actions": {"default_workflow_permissions": str, "can_approve_pull_request_reviews": bool,
               "allowed_actions": str},
   "security": {key: "enabled"|"disabled"},
   "required_status_checks": [str], "files_present": [str]}
Unknown/missing fields in a snapshot are findings (UNVERIFIED), never passes.
Exit: 0 no drift, 1 drift found, 2 usage/io error.
"""
import argparse
import copy
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from validate_policy import validate  # noqa: E402


def load_policy(path):
    policy = json.loads(Path(path).read_text())
    errs = validate(policy)
    if errs:
        raise ValueError("policy invalid: " + "; ".join(errs))
    return policy


def expected_snapshot(policy, repo):
    """The compliant normalized snapshot for one repo, derived from policy."""
    d = policy["defaults"]
    vis = repo["visibility_recommendation"]
    return {
        "name": repo["name"], "exists": True,
        "visibility": "public" if vis == "public" else "private",
        "default_branch": d["default_branch"],
        "features": dict(d["features"]), "merge": dict(d["merge"]),
        "rulesets": copy.deepcopy(d["rulesets"]),
        "actions": {k: d["actions"][k] for k in
                    ("default_workflow_permissions", "can_approve_pull_request_reviews",
                     "allowed_actions", "enabled")},
        "security": {k: d["security"][k] for k in (
            "secret_scanning", "secret_scanning_push_protection",
            "secret_scanning_validity_checks", "secret_scanning_non_provider_patterns",
            "dependabot_alerts", "dependabot_security_updates",
            "private_vulnerability_reporting")},
        "required_status_checks": list(repo["required_status_checks"]),
        "files_present": list(d["required_files"]),
    }


def _cmp(findings, repo, path, expected, actual):
    if actual is None:
        findings.append({"repo": repo, "control": path, "status": "UNVERIFIED",
                         "expected": expected, "actual": None})
    elif actual != expected:
        findings.append({"repo": repo, "control": path, "status": "DRIFT",
                         "expected": expected, "actual": actual})


def audit_repo(policy, repo, snap):
    findings = []
    name = repo["name"]
    if not snap or snap.get("exists") is not True:
        return [{"repo": name, "control": "exists", "status": "NOT_CREATED",
                 "expected": True, "actual": bool(snap and snap.get("exists"))}]
    exp = expected_snapshot(policy, repo)
    _cmp(findings, name, "visibility", exp["visibility"], snap.get("visibility"))
    _cmp(findings, name, "default_branch", exp["default_branch"], snap.get("default_branch"))
    for section in ("features", "merge", "actions", "security"):
        for k, v in exp[section].items():
            _cmp(findings, name, f"{section}.{k}", v, (snap.get(section) or {}).get(k))
    for rs_name, rs in exp["rulesets"].items():
        actual_rs = (snap.get("rulesets") or {}).get(rs_name)
        if actual_rs is None:
            findings.append({"repo": name, "control": f"rulesets.{rs_name}",
                             "status": "UNVERIFIED", "expected": "present", "actual": None})
            continue
        _cmp(findings, name, f"rulesets.{rs_name}.enforcement", "active", actual_rs.get("enforcement"))
        _cmp(findings, name, f"rulesets.{rs_name}.bypass_actors", [], actual_rs.get("bypass_actors"))
        actual_include = actual_rs.get("include")
        if rs_name == "main" and actual_include == ["~DEFAULT_BRANCH"] \
                and snap.get("default_branch") == "main":
            actual_include = rs["include"]  # equivalent; policy prefers explicit ref
        _cmp(findings, name, f"rulesets.{rs_name}.include", rs["include"], actual_include)
        for k, v in rs["rules"].items():
            if isinstance(v, dict):
                for kk, vv in v.items():
                    _cmp(findings, name, f"rulesets.{rs_name}.rules.{k}.{kk}", vv,
                         ((actual_rs.get("rules") or {}).get(k) or {}).get(kk))
            else:
                _cmp(findings, name, f"rulesets.{rs_name}.rules.{k}", v,
                     (actual_rs.get("rules") or {}).get(k))
    actual_checks = snap.get("required_status_checks")
    if actual_checks is None:
        findings.append({"repo": name, "control": "required_status_checks",
                         "status": "UNVERIFIED", "expected": exp["required_status_checks"],
                         "actual": None})
    else:
        for c in exp["required_status_checks"]:
            if c not in actual_checks:
                findings.append({"repo": name, "control": f"required_status_checks.{c}",
                                 "status": "DRIFT", "expected": "present", "actual": "missing"})
    actual_files = snap.get("files_present")
    if actual_files is None:
        findings.append({"repo": name, "control": "files_present", "status": "UNVERIFIED",
                         "expected": exp["files_present"], "actual": None})
    else:
        for fn in exp["files_present"]:
            if fn not in actual_files:
                findings.append({"repo": name, "control": f"files_present.{fn}",
                                 "status": "DRIFT", "expected": "present", "actual": "missing"})
    return findings


def audit_snapshot(policy, snapshot):
    by_name = {r.get("name"): r for r in snapshot.get("repos", [])}
    findings = []
    for repo in policy["repos"]:
        findings.extend(audit_repo(policy, repo, by_name.get(repo["name"])))
    return findings


def summarize(findings):
    counts = {}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    return counts


# --- GitHub API mode (GET only, allowlisted paths, token never printed) ---
def github_get(path, token):
    if not path.startswith("/repos/Routbe/"):
        raise ValueError(f"path not allowlisted: {path}")
    req = urllib.request.Request("https://api.github.com" + path, method="GET")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "rout-wp1-drift-audit")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        return e.code, {}


def snapshot_from_github(policy, token):
    repos = []
    for repo in policy["repos"]:
        name = repo["name"]
        status, data = github_get(f"/repos/Routbe/{name}", token)
        if status != 200:
            repos.append({"name": name, "exists": False, "http_status": status})
            continue
        snap = {"name": name, "exists": True, "visibility": data.get("visibility"),
                "default_branch": data.get("default_branch"),
                "features": {k: data.get(k) for k in
                             ("has_wiki", "has_projects", "has_discussions", "has_issues")},
                "merge": {k: data.get(k) for k in
                          ("allow_squash_merge", "allow_merge_commit", "allow_rebase_merge",
                           "allow_auto_merge", "delete_branch_on_merge")},
                "security": {k: (v or {}).get("status") for k, v in
                             (data.get("security_and_analysis") or {}).items()},
                "rulesets": {}, "actions": {}}
        _, rulesets = github_get(f"/repos/Routbe/{name}/rulesets?includes_parents=true", token)
        if isinstance(rulesets, list):
            for rs in rulesets:
                _, detail = github_get(f"/repos/Routbe/{name}/rulesets/{rs['id']}", token)
                key = "main" if rs.get("target") == "branch" else "release_tags"
                rules = {}
                for r in detail.get("rules") or []:
                    rules[r["type"]] = r.get("parameters") if r.get("parameters") else True
                # normalize pull_request / status-check parameter shapes
                pr = rules.get("pull_request")
                if isinstance(pr, dict):
                    rules["pull_request"] = {k: pr.get(k) for k in (
                        "required_approving_review_count", "dismiss_stale_reviews_on_push",
                        "require_code_owner_review", "require_last_push_approval",
                        "required_review_thread_resolution", "allowed_merge_methods")}
                sc = rules.get("required_status_checks")
                if isinstance(sc, dict):
                    snap["required_status_checks"] = [
                        c.get("context") for c in sc.get("required_status_checks") or []]
                    rules["required_status_checks"] = {
                        "strict_required_status_checks_policy":
                            sc.get("strict_required_status_checks_policy"),
                        "do_not_enforce_on_create": sc.get("do_not_enforce_on_create")}
                snap["rulesets"][key] = {
                    "enforcement": detail.get("enforcement"),
                    "bypass_actors": detail.get("bypass_actors") or [],
                    "include": ((detail.get("conditions") or {}).get("ref_name") or {}).get("include"),
                    "rules": rules}
        _, wf = github_get(f"/repos/Routbe/{name}/actions/permissions/workflow", token)
        _, perms = github_get(f"/repos/Routbe/{name}/actions/permissions", token)
        snap["actions"] = {
            "default_workflow_permissions": wf.get("default_workflow_permissions"),
            "can_approve_pull_request_reviews": wf.get("can_approve_pull_request_reviews"),
            "allowed_actions": perms.get("allowed_actions"),
            "enabled": perms.get("enabled")}
        repos.append(snap)
    return {"repos": repos}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--policy", default=str(ROOT / "policy" / "repos.json"))
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--fixture", default=str(ROOT / "tests" / "fixtures" / "compliant.json"))
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--github-api", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        policy = load_policy(args.policy)
    except Exception as e:
        print(f"ERROR {e}")
        return 2
    if args.self_test:
        ok = True
        for fixture, expect_drift in (("compliant.json", 0), ("drifted.json", None)):
            snap = json.loads((ROOT / "tests" / "fixtures" / fixture).read_text())
            findings = audit_snapshot(policy, snap)
            counts = summarize(findings)
            drift = counts.get("DRIFT", 0) + counts.get("UNVERIFIED", 0)
            print(f"{fixture}: findings={len(findings)} counts={counts}")
            if expect_drift is not None and drift != expect_drift:
                ok = False
            if expect_drift is None and drift == 0:
                ok = False
        print("SELF-TEST PASS" if ok else "SELF-TEST FAIL")
        return 0 if ok else 1
    if args.github_api:
        token = os.environ.get("GITHUB_TOKEN", "")
        snapshot = snapshot_from_github(policy, token)
    elif args.offline:
        snapshot = json.loads(Path(args.fixture).read_text())
    else:
        ap.print_help()
        return 2
    findings = audit_snapshot(policy, snapshot)
    counts = summarize(findings)
    if args.json:
        print(json.dumps({"counts": counts, "findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"{f['status']} {f['repo']} {f['control']} expected={f['expected']!r} actual={f['actual']!r}")
        print(f"total findings={len(findings)} counts={counts}")
    drift = counts.get("DRIFT", 0) + counts.get("UNVERIFIED", 0)
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
