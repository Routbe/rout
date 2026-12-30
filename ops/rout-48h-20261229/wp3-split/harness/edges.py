#!/usr/bin/env python3
"""Import-edge matrix over classified files (read-only clone). ROUT / Delplanche.
Resolves @/ -> src/ and relative imports; tries .ts/.tsx/.js/.jsx/.mdx/index.*.
Unresolved (packages, css, json) counted separately, never silently dropped."""
import json, re, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path
HERE=Path(__file__).resolve().parent; ROOT=HERE.parent
CLONE=Path(sys.argv[1]) if len(sys.argv)>1 else Path.home()/"workspace/track6-web-public-20261229/repo"
inv=json.loads((ROOT/"inventory.json").read_text())
target={r["path"]:r["target"] for r in inv["files"]}
files=set(target)
IMP=re.compile(r"""(?:from|import|require\()\s*['"]([^'"]+)['"]""")
EXTS=["",".ts",".tsx",".js",".jsx",".mdx",".json","/index.ts","/index.tsx","/index.js"]
def resolve(src,spec):
    if spec.startswith("@/"): base="src/"+spec[2:]
    elif spec.startswith("."):
        base=str((Path(src).parent/spec))
        # normalise .. without touching fs
        parts=[]
        for seg in base.split("/"):
            if seg=="..":
                if parts: parts.pop()
            elif seg not in (".",""): parts.append(seg)
        base="/".join(parts)
    else: return None
    for e in EXTS:
        if base+e in files: return base+e
    return "UNRESOLVED:"+spec
edges=Counter(); examples=defaultdict(list); unresolved=Counter()
for p in sorted(files):
    if not p.endswith((".ts",".tsx",".js",".jsx")): continue
    try: text=(CLONE/p).read_text(errors="ignore")
    except OSError: continue
    for spec in IMP.findall(text):
        r=resolve(p,spec)
        if r is None: continue
        if r.startswith("UNRESOLVED:"): unresolved[spec]+=1; continue
        a,b=target[p],target[r]
        if a!=b:
            edges[f"{a} -> {b}"]+=1
            if len(examples[f"{a} -> {b}"])<5: examples[f"{a} -> {b}"].append(f"{p} -> {r}")
out={"cross_target_edges":dict(sorted(edges.items(),key=lambda x:-x[1])),
     "examples":dict(examples),"unresolved_distinct":len(unresolved),
     "unresolved_total":sum(unresolved.values()),
     "unresolved_top":unresolved.most_common(20),
     "key":{"admin->os+web-public":edges["rout-admin -> rout-os"]+edges["rout-admin -> rout-web-public"],
            "os+web-public->admin":edges["rout-os -> rout-admin"]+edges["rout-web-public -> rout-admin"],
            "tcb->admin":edges["rout-tcb -> rout-admin"],"admin->tcb":edges["rout-admin -> rout-tcb"],
            "os->admin":edges["rout-os -> rout-admin"],"web-public->admin":edges["rout-web-public -> rout-admin"]}}
(ROOT/"edges.json").write_text(json.dumps(out,indent=1))
print(json.dumps(out["key"],indent=1)); print("unresolved",out["unresolved_total"],out["unresolved_distinct"])
for k,v in out["cross_target_edges"].items(): print(v,k)
