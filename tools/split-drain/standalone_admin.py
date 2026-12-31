#!/usr/bin/env python3
"""Materialize standalone rout-admin clean subset (Track D) - ROUT / Delplanche.
Copies admin+shared files whose transitive internal closure stays inside
admin+shared (no rout-os/web-public/connectors/mail/post/tcb imports),
plus tsconfig. Route entrypoints (src/routes/**) are excluded and counted:
their createFileRoute typing comes from the generated route tree, which
is regenerated per repo at the cut (classifier: delete-review), so they
cannot typecheck against a tree that does not exist standalone yet.
admin->os+web edges are counted by recount.py (ratchet 0).
Usage: standalone_admin.py <outdir>"""
import importlib.util, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("recount", ROOT / "tools/split-drain/recount.py")
rec = importlib.util.module_from_spec(spec); spec.loader.exec_module(rec)
def main():
    out = Path(sys.argv[1])
    files = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
    untracked = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    files = sorted(set(files) | {f for f in untracked if f.startswith("src/")})
    target = {p: rec.classify(p)[0] for p in files}; fileset = set(files)
    def resolve(src, s):
        if s.startswith("@/"): base = "src/" + s[2:]
        elif s.startswith("."):
            parts = []
            for seg in (str(Path(src).parent / s)).split("/"):
                if seg == "..":
                    if parts: parts.pop()
                elif seg not in (".", ""): parts.append(seg)
            base = "/".join(parts)
        else: return None
        base = base.split("?")[0]
        for e in rec.EXTS:
            if base + e in fileset: return base + e
        return None
    deps = {}
    for p in files:
        if not p.endswith((".ts", ".tsx")): continue
        ds = set()
        for line in (ROOT / p).read_text(errors="ignore").splitlines():
            for s in rec.IMP.findall(line):
                r = resolve(p, s)
                if r: ds.add(r)
        deps[p] = ds
    pool = [p for p in files if target[p] in ("rout-admin", "rout-shared")
            and p.startswith("src/") and ".test." not in p
            and not p.startswith("src/routes/")]
    routes_excluded = [p for p in files if target[p] == "rout-admin"
                       and p.startswith("src/routes/") and ".test." not in p]
    clean = set(); changed = True
    while changed:
        changed = False
        for p in pool:
            if p in clean: continue
            if all(d in clean or target.get(d) in ("rout-admin", "rout-shared") and d not in deps
                   for d in deps.get(p, [])) and all(d in clean for d in deps.get(p, []) if d.endswith((".ts", ".tsx"))):
                clean.add(p); changed = True
    # non-code assets (locales json) follow their importers
    assets = {d for p in clean for d in deps.get(p, []) if not d.endswith((".ts", ".tsx"))}
    admin_total = [p for p in pool if target[p] == "rout-admin" and p.endswith((".ts", ".tsx"))]
    admin_clean = sorted(p for p in clean if target[p] == "rout-admin")
    if out.exists(): shutil.rmtree(out)
    for p in sorted(clean | assets):
        d = out / p; d.parent.mkdir(parents=True, exist_ok=True); shutil.copy(ROOT / p, d)
    ts = {"include": ["src/**/*.ts", "src/**/*.tsx"], "exclude": ["**/*.test.ts", "**/*.test.tsx"],
          "compilerOptions": {"target": "ES2022", "jsx": "react-jsx", "module": "ESNext",
            "lib": ["ES2022", "DOM", "DOM.Iterable"], "types": ["vite/client", "vitest/globals", "node"],
            "moduleResolution": "Bundler", "allowImportingTsExtensions": True, "noEmit": True,
            "skipLibCheck": True, "strict": False, "strictNullChecks": True,
            "noUncheckedSideEffectImports": True, "paths": {"@/*": ["./src/*"]}}}
    (out / "tsconfig.json").write_text(json.dumps(ts, indent=1))
    summary = {"admin_total": len(admin_total), "admin_clean": len(admin_clean),
               "shared_clean": len([p for p in clean if target[p] == "rout-shared"]),
               "routes_excluded": len(routes_excluded),
               "files": sorted(clean)}
    (out / "CLEAN-SUBSET.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: summary[k] for k in ("admin_total", "admin_clean", "shared_clean", "routes_excluded")}))
if __name__ == "__main__": main()
