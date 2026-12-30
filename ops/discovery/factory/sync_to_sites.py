#!/usr/bin/env python3
"""Vendor discovery assets (Draft #382 factory output) into the routmail
(tier-sss site, #380) and routpost (blokb site, #378) builds so their
build.py stays reproducible without reaching outside the site tree.
Writes <site>/discovery/<domain>/... + PROVENANCE.json (sha256 per file).
No live/DNS/cloud mutation; gen59/main/PQ-day untouched."""
import hashlib, json, os, shutil
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
SITES = [
    (os.path.expanduser("~/workspace/tier-sss-20261230/site"),
     ["routmail.eu", "docs.rout.be"],
     ["routmail-zero-disk-router", "routmail-policy-flow", "rout-identity-graph"]),
    (os.path.expanduser("~/workspace/blokb-routpost-20261230/site"),
     ["routpost.eu"],
     ["routpost-cid-compiler", "rout-identity-graph"]),
]
def sha(b): return hashlib.sha256(b).hexdigest()
for site, domains, diagrams in SITES:
    dest_root = os.path.join(site, "discovery")
    if os.path.isdir(dest_root): shutil.rmtree(dest_root)
    prov = {"source": "discovery-20261230 factory (Draft #382), text-overflow fixed",
            "org_id": "https://rout.be/#org", "files": {}}
    for dom in domains:
        src = os.path.join(DIST, dom)
        for dp, _, fns in os.walk(src):
            for fn in sorted(fns):
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, DIST)
                if "presskit" in rel and fn.endswith("-1024.png"): continue
                if fn == "head-snippet.html": continue  # wired into build.py head
                out = os.path.join(dest_root, rel)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                data = open(full, "rb").read()
                open(out, "wb").write(data)
                prov["files"][rel] = sha(data)
    for slug in diagrams:
        for ext in ("png", "webp"):
            rel = f"diagrams/{slug}-1600x900.{ext}"
            data = open(os.path.join(DIST, rel), "rb").read()
            out = os.path.join(dest_root, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            open(out, "wb").write(data)
            prov["files"][rel] = sha(data)
    with open(os.path.join(dest_root, "PROVENANCE.json"), "w") as f:
        json.dump(prov, f, indent=1, sort_keys=True)
    print(site, len(prov["files"]), "files vendored")
