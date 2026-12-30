#!/usr/bin/env python3
"""Recount cross-target import edges incl. dynamic import() — ROUT / Delplanche.
WP3 edges.py regex missed import("...") dynamic edges. This recount is the
ratchet baseline for Blok B drain batch 0. Read-only over a clone."""
import json, re, sys
from collections import Counter, defaultdict
from pathlib import Path
CLONE = Path(sys.argv[1])
INV = Path.home()/"workspace/rout-48h-20261229/wp3-split/inventory.json"
target = {r["path"]: r["target"] for r in json.loads(INV.read_text())["files"]}
# files created by drain batch 0, classified by the same WP3 rules
target.setdefault("src/lib/badge-claims-admin.server.ts", "rout-admin")
# files created/moved by drain batch 1, same WP3 rules (*-admin. = admin)
target.setdefault("src/lib/feature-blocks.server.ts", "rout-os")
target.setdefault("src/lib/contact-triage-admin.server.ts", "rout-admin")
target.pop("src/lib/contact-triage.server.ts", None)  # moved, deleted
files = set(target)
IMP = re.compile(r"""(?:from|import|require\()\s*\(?\s*['"]([^'"]+)['"]""")
EXTS = ["", ".ts", ".tsx", ".js", ".jsx", ".mdx", ".json", "/index.ts", "/index.tsx", "/index.js"]
def resolve(src, spec):
    if spec.startswith("@/"): base = "src/" + spec[2:]
    elif spec.startswith("."):
        parts = []
        for seg in (str(Path(src).parent / spec)).split("/"):
            if seg == "..":
                if parts: parts.pop()
            elif seg not in (".", ""): parts.append(seg)
        base = "/".join(parts)
    else: return None
    for e in EXTS:
        if base + e in files: return base + e
    return None
edges = Counter(); detail = defaultdict(list); unresolved = Counter()
for p in sorted(files):
    if not p.endswith((".ts", ".tsx", ".js", ".jsx")): continue
    fp = CLONE / p
    if not fp.exists(): continue
    for lineno, line in enumerate(fp.read_text(errors="ignore").splitlines(), 1):
        if re.match(r"\s*(?:import|export)\s+type\b", line): continue
        for spec in IMP.findall(line):
            r = resolve(p, spec)
            if r is None:
                if spec.startswith(("@/", ".")): unresolved[spec] += 1
                continue
            a, b = target[p], target[r]
            if a != b:
                edges[f"{a} -> {b}"] += 1
                detail[f"{a} -> {b}"].append(f"{p}:{lineno} -> {r}")
out = {"clone": str(CLONE), "cross_target_edges": dict(sorted(edges.items(), key=lambda x: -x[1])),
       "key": {"admin->os+web-public": edges["rout-admin -> rout-os"] + edges["rout-admin -> rout-web-public"],
               "os+web-public->admin": edges["rout-os -> rout-admin"] + edges["rout-web-public -> rout-admin"],
               "os->admin": edges["rout-os -> rout-admin"], "web-public->admin": edges["rout-web-public -> rout-admin"],
               "admin->tcb": edges["rout-admin -> rout-tcb"], "tcb->admin": edges["rout-tcb -> rout-admin"]},
       "detail_admin_os_top_targets": Counter(d.split(" -> ")[1] for d in detail["rout-admin -> rout-os"]).most_common(40),
       "detail_os_admin": detail["rout-os -> rout-admin"],
       "detail_admin_web": detail["rout-admin -> rout-web-public"],
       "unresolved_internal": dict(unresolved.most_common(20))}
print(json.dumps(out, indent=1))
Path(sys.argv[2]).write_text(json.dumps(out, indent=1)) if len(sys.argv) > 2 else None
