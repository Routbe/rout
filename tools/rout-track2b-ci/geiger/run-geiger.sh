#!/usr/bin/env bash
# cargo-geiger on the 6 clean-room exports (Track D, PR #388 pinned
# head). Exports are mostly TS; their Rust surface is the 0-dep
# validator crate per export (forbid(unsafe_code)). Geiger must
# report 0 unsafe there, and >0 on a planted unsafe fixture.
set -euo pipefail
EXPORTS_HEAD=dc338aa84e2284875186cb3518e0eb49eb305bb8
WORK=$(mktemp -d)
echo "fetching pinned exports head $EXPORTS_HEAD"
git fetch --depth=1 origin "$EXPORTS_HEAD"
git worktree add --detach "$WORK/tree" FETCH_HEAD >/dev/null
(cd "$WORK/tree" && python3 exports/generate.py "$WORK/exports")
cargo geiger --version
fail=0
for e in rout-spec rout-web-public rout-ops rout-mail rout-post rout-core; do
  out="$WORK/$e.geiger.json"
  (cd "$WORK/exports/$e/validator" && cargo geiger --output-format Json > "$out" 2>"$WORK/$e.err") || true
  python3 - "$e" "$out" <<'PYEOF' || fail=1
import json, sys
name, path = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(path))
except Exception as ex:
    print(f"GEIGERRESULT export={name} verdict=FAIL unparseable {ex}"); sys.exit(1)
total = 0; pkgs = 0
def walk(x):
    global total, pkgs
    if isinstance(x, dict):
        if "unsafety" in x and isinstance(x["unsafety"], dict):
            pkgs += 1
            stack = [x["unsafety"]]
            while stack:
                y = stack.pop()
                if isinstance(y, dict):
                    for k, v in y.items():
                        if k in ("unsafe", "unsafe_") and isinstance(v, int):
                            total += v
                        else:
                            stack.append(v)
                elif isinstance(y, list):
                    stack.extend(y)
        for v in x.values(): walk(v)
    elif isinstance(x, list):
        for v in x: walk(v)
walk(d)
print(f"GEIGERRESULT export={name} packages_with_counts={pkgs} unsafe_total={total} verdict={'PASS' if total == 0 else 'FAIL'}")
sys.exit(0 if total == 0 and pkgs >= 1 else 1)
PYEOF
done
echo "== negative fixture: planted unsafe must be counted"
mkdir -p "$WORK/fixture/src"
cat > "$WORK/fixture/Cargo.toml" <<'TOML'
[package]
name = "geiger-fixture"
version = "0.1.0"
edition = "2021"
TOML
cat > "$WORK/fixture/src/main.rs" <<'RS'
unsafe fn deref(p: *const u8) -> u8 { unsafe { *p } }
fn main() { let x = 1u8; println!("{}", unsafe { deref(&x) }); }
RS
(cd "$WORK/fixture" && cargo geiger --output-format Json > "$WORK/fixture.json" 2>/dev/null) || true
python3 - "$WORK/fixture.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1])); total = 0
def walk(x):
    global total
    if isinstance(x, dict):
        if isinstance(x.get("unsafety"), dict):
            stack = [x["unsafety"]]
            while stack:
                y = stack.pop()
                if isinstance(y, dict):
                    for k, v in y.items():
                        if k in ("unsafe", "unsafe_") and isinstance(v, int):
                            total += v
                        else:
                            stack.append(v)
                elif isinstance(y, list):
                    stack.extend(y)
        for v in x.values(): walk(v)
    elif isinstance(x, list):
        for v in x: walk(v)
walk(d)
print(f"GEIGERRESULT fixture unsafe_total={total} verdict={'PASS' if total > 0 else 'FAIL'}")
sys.exit(0 if total > 0 else 1)
PYEOF
git worktree remove --force "$WORK/tree" || true
[ "$fail" -eq 0 ] && echo "geiger gate PASS (6/6 exports validator unsafe=0; scope: Rust validator surface)"
exit "$fail"
