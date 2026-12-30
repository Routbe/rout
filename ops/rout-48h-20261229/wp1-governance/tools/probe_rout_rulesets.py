#!/usr/bin/env python3
"""Read-only probe: Routbe/rout rulesets + main protection summary.

GET only, via the registered custom.github-pat credential surrogate.
Never prints credentials. Output is a sanitized summary (names, targets,
enforcement, rule types, bypass actor count) - no actor identities.
"""
import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

BASE = "https://api.github.com"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")


def get(path):
    req = urllib.request.Request(BASE + path, method="GET")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "rout-wp1-governance-probe")
    add_surrogate_to_request(req, "custom.github-pat", allowed_hosts=["api.github.com"])
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, read_json_response(resp)
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode("utf-8"))
        except Exception:
            payload = {"message": "HTTP %d" % e.code}
        return e.code, payload


def main():
    out = {}
    status, rulesets = get("/repos/Routbe/rout/rulesets?includes_parents=true")
    out["rulesets_status"] = status
    if status == 200 and isinstance(rulesets, list):
        summary = []
        for rs in rulesets:
            detail_status, detail = get("/repos/Routbe/rout/rulesets/%s" % rs["id"])
            entry = {
                "id": rs.get("id"), "name": rs.get("name"),
                "target": rs.get("target"), "enforcement": rs.get("enforcement"),
                "source_type": rs.get("source_type"),
                "detail_status": detail_status,
            }
            if detail_status == 200:
                entry["bypass_actor_count"] = len(detail.get("bypass_actors") or [])
                entry["conditions"] = detail.get("conditions")
                entry["rules"] = [
                    {"type": r.get("type"), "parameters": r.get("parameters")}
                    for r in (detail.get("rules") or [])
                ]
            summary.append(entry)
        out["rulesets"] = summary
    else:
        out["rulesets_error"] = (rulesets or {}).get("message")
    status, prot = get("/repos/Routbe/rout/branches/main/protection")
    out["branch_protection_status"] = status
    if status == 200:
        out["branch_protection_keys"] = sorted(prot.keys())
    else:
        out["branch_protection_error"] = (prot or {}).get("message")
    status, repo = get("/repos/Routbe/rout")
    out["repo_status"] = status
    if status == 200:
        out["repo"] = {k: repo.get(k) for k in (
            "full_name", "private", "visibility", "default_branch",
            "has_wiki", "has_projects", "has_discussions", "has_issues",
            "delete_branch_on_merge", "allow_squash_merge",
            "allow_merge_commit", "allow_rebase_merge", "archived")}
        sa = repo.get("security_and_analysis") or {}
        out["repo"]["security_and_analysis"] = {
            k: (v or {}).get("status") for k, v in sa.items()}
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
