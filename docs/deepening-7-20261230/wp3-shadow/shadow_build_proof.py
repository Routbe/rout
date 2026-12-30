#!/usr/bin/env python3
"""WP3 shadow workspace build proof. ROUT / Delplanche.
Physically assembles rout-os and rout-admin trees (per 48h WP3 classifier
inventory) into /tmp, then: (1) byte/path contamination scan, (2) exact
cross-boundary import list, (3) tsc --noEmit per tree, (4) bun build probe.
Read-only on source clone; writes only /tmp + result JSON beside this file.
"""
import hashlib, json, re, shutil, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path

CLONE = Path.home() / "workspace/track6-web-public-20261229/repo"
INV = Path.home() / "workspace/rout-48h-20261229/wp3-split/inventory.json"
SHADOW = Path("/tmp/rout-deep7/shadow")
DEPS = Path.home() / "workspace/rout-deepening7-20261230/.tmp-deps/node_modules"
OUT = Path(__file__).resolve().parent / "result.json"
IMP = re.compile(r"""(?:from|import|require\()\s*['"]([^'"]+)['"]""")
EXTS = ["", ".ts", ".tsx", ".js", ".jsx", ".mdx", ".json", "/index.ts", "/index.tsx", "/index.js"]

inv = json.loads(INV.read_text())["files"]
target = {r["path"]: r["target"] for r in inv}
files = set(target)
head = subprocess.run(["git", "-C", str(CLONE), "rev-parse", "HEAD"],
                      capture_output=True, text=True).stdout.strip()
dirty = subprocess.run(["git", "-C", str(CLONE), "status", "--porcelain"],
                       capture_output=True, text=True).stdout.strip()

def resolve(src, spec):
    if spec.startswith("@/"):
        base = "src/" + spec[2:]
    elif spec.startswith("."):
        parts = []
        for seg in str(Path(src).parent / spec).split("/"):
            if seg == "..":
                if parts: parts.pop()
            elif seg not in (".", ""):
                parts.append(seg)
        base = "/".join(parts)
    else:
        return None
    for e in EXTS:
        if base + e in files:
            return base + e
    return "UNRESOLVED:" + spec

result = {"source_commit": head, "source_dirty": bool(dirty), "trees": {}}
if SHADOW.exists():
    shutil.rmtree(SHADOW)

for tree in ("rout-os", "rout-admin"):
    paths = sorted(p for p, t in target.items() if t == tree)
    dest = SHADOW / tree
    total_bytes = 0
    for p in paths:
        src, dst = CLONE / p, dest / p
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file():
            shutil.copy2(src, dst)
            total_bytes += dst.stat().st_size
    # contamination: any file in this tree classified to another bucket?
    present = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
    foreign = [p for p in present if target.get(p) != tree]
    # exact cross-boundary imports from this tree
    cross = Counter(); examples = defaultdict(list); unresolved = Counter()
    for p in paths:
        if not p.endswith((".ts", ".tsx", ".js", ".jsx")):
            continue
        try:
            text = (CLONE / p).read_text(errors="ignore")
        except OSError:
            continue
        for spec in IMP.findall(text):
            r = resolve(p, spec)
            if r is None:
                continue
            if r.startswith("UNRESOLVED:"):
                unresolved[spec] += 1
                continue
            if target[r] != tree:
                cross[target[r]] += 1
                if len(examples[target[r]]) < 8:
                    examples[target[r]].append(f"{p} -> {r}")
    result["trees"][tree] = {
        "files": len(present), "bytes": total_bytes,
        "foreign_files": foreign,
        "cross_imports_by_target": dict(cross.most_common()),
        "cross_examples": dict(examples),
        "unresolved_internal_specifiers": sum(unresolved.values()),
    }
    # tsconfig + node_modules symlink for tsc/bundler probes
    (dest / "tsconfig.json").write_text(json.dumps({
        "include": ["src/**/*.ts", "src/**/*.tsx"],
        "compilerOptions": {
            "target": "ES2022", "jsx": "react-jsx", "module": "ESNext",
            "lib": ["ES2022", "DOM", "DOM.Iterable"],
            "types": ["vite/client", "vitest/globals"],
            "moduleResolution": "Bundler", "allowImportingTsExtensions": True,
            "noEmit": True, "skipLibCheck": True, "strict": False,
            "strictNullChecks": True, "noUncheckedSideEffectImports": True,
            "paths": {"@/*": ["./src/*"]}}}))
    if DEPS.exists() and not (dest / "node_modules").exists():
        (dest / "node_modules").symlink_to(DEPS)

# admin-byte scan inside rout-os: admin route strings / admin-only identifiers
admin_paths = [p for p, t in target.items() if t == "rout-admin"]
needles = ["/admin/", "adminAccessDecision", "rout-admin"]
scan = {}
for tree in ("rout-os", "rout-admin"):
    hits = Counter()
    for p in (SHADOW / tree).rglob("*"):
        if p.is_file() and p.suffix in (".ts", ".tsx", ".js", ".jsx", ".json", ".md"):
            t = p.read_text(errors="ignore")
            for n in needles:
                if n in t:
                    hits[n] += 1
    scan[tree] = dict(hits)
result["needle_scan_files_containing"] = scan

def run(cmd, cwd, timeout=240):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except subprocess.TimeoutExpired as e:
        return "TIMEOUT", (e.stdout or b"").decode(errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")

for tree, entry in (("rout-os", "src/router.tsx"), ("rout-admin", None)):
    dest = SHADOW / tree
    code, out = run([str(DEPS / "typescript/bin/tsc"), "--noEmit", "-p", "tsconfig.json"], dest)
    errs = [l for l in out.splitlines() if "error TS" in l]
    codes = Counter(re.search(r"error (TS\d+)", l).group(1) for l in errs if re.search(r"error (TS\d+)", l))
    missing = Counter(re.findall(r"Cannot find module '([^']+)'", out))
    result["trees"][tree]["tsc"] = {
        "exit": code, "error_lines": len(errs), "codes": dict(codes.most_common(10)),
        "missing_modules_top": missing.most_common(15),
        "missing_module_kinds": len(missing),
        "first_errors": errs[:10]}
    (Path(__file__).parent / f"tsc-{tree}.log").write_text(out)
    # bundler probe: bun build entry (admin: synthetic entry importing its routes)
    if entry is None:
        routes = sorted(str(p.relative_to(dest)) for p in (dest / "src/routes").rglob("*.tsx"))
        (dest / "shadow-entry.ts").write_text(
            "\n".join(f'import "./{r}";' for r in routes) + "\n")
        entry = "shadow-entry.ts"
    code, out = run(["bun", "build", entry, "--target=browser",
                     "--outdir", str(dest / "dist-probe")], dest, timeout=180)
    result["trees"][tree]["bun_build"] = {
        "entry": entry, "exit": code,
        "error_lines": [l for l in out.splitlines() if "error" in l.lower()][:15],
        "tail": out.splitlines()[-5:]}
    (Path(__file__).parent / f"bun-build-{tree}.log").write_text(out)

OUT.write_text(json.dumps(result, indent=1))
print(json.dumps(result, indent=1)[:6000])
