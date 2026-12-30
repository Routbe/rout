#!/usr/bin/env python3
"""Read-only metadata check for Routbe/rout-route-planner. GET only.
No clone, no copy, no rename, no deploy, no mutation."""
import json, sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        raise RuntimeError("redirect refused")

def get(path):
    req = urllib.request.Request("https://api.github.com" + path, method="GET")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "Muse-wp2-forensic-readonly")
    add_surrogate_to_request(req, "custom.github-pat", allowed_hosts=["api.github.com"])
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as r:
            return r.status, read_json_response(r)
    except urllib.error.HTTPError as e:
        return e.code, {"message": f"HTTP {e.code}"}

status, repo = get("/repos/Routbe/rout-route-planner")
out = {"http_status": status, "method": "GET only", "clone": False, "copy": False}
if status == 200:
    keep = ["full_name","private","visibility","archived","disabled","fork","created_at",
            "updated_at","pushed_at","size","default_branch","description","homepage",
            "language","topics","open_issues_count","forks_count","stargazers_count","watchers_count"]
    out["repo"] = {k: repo.get(k) for k in keep}
    lic = repo.get("license") or {}
    out["repo"]["license_spdx"] = lic.get("spdx_id")
    out["repo"]["owner_login"] = (repo.get("owner") or {}).get("login")
    out["repo"]["owner_type"] = (repo.get("owner") or {}).get("type")
    s2, langs = get("/repos/Routbe/rout-route-planner/languages")
    out["languages_status"] = s2
    out["languages_bytes"] = langs if s2 == 200 else None
    s3, branches = get("/repos/Routbe/rout-route-planner/branches?per_page=100")
    out["branches_status"] = s3
    out["branch_names"] = [b.get("name") for b in branches] if s3 == 200 and isinstance(branches, list) else None
    s4, tree = get(f"/repos/Routbe/rout-route-planner/git/trees/{repo.get('default_branch')}?recursive=0")
    out["root_tree_status"] = s4
    if s4 == 200 and isinstance(tree, dict):
        out["root_entries"] = [{"path": t.get("path"), "type": t.get("type"), "size": t.get("size")}
                               for t in tree.get("tree", [])]
        out["root_tree_truncated"] = tree.get("truncated")
print(json.dumps(out, indent=2, sort_keys=True))
