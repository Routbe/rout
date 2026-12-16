#!/usr/bin/env python3
"""npm per-package jurisdiction ratchet (Apex wave3).

Every DIRECT dependency in package.json + worker/package.json
must be classified exactly once in register.json
(jurisdiction + basis + exit). Fails on: unclassified direct
dep, stale register entry, version-spec drift vs the manifest,
or US+unknown count above the recorded baseline (the debt may
only shrink; growing it requires a reviewed register change
that lowers another entry). Transitive deps are NOT covered
(named GAP). --self-test proves the canaries bite.
"""
import copy
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MANIFESTS = ["package.json", "worker/package.json"]
CLASSES = {"US", "EU-EEA", "UK", "CH", "other", "unknown"}


def direct_deps(manifests):
    deps = {}
    for src, pkg in manifests.items():
        for kind in ("dependencies", "devDependencies"):
            for name, ver in pkg.get(kind, {}).items():
                deps.setdefault(name, {"version_spec": ver, "manifests": []})
                deps[name]["manifests"].append(src)
    return deps


def check(register, manifests):
    fail = []
    deps = direct_deps(manifests)
    pkgs = register.get("packages", {})
    for name in sorted(set(deps) - set(pkgs)):
        fail.append(f"unclassified direct dep: {name}")
    for name in sorted(set(pkgs) - set(deps)):
        fail.append(f"stale register entry: {name}")
    for name in sorted(set(deps) & set(pkgs)):
        entry = pkgs[name]
        if entry.get("jurisdiction") not in CLASSES:
            fail.append(f"{name}: bad jurisdiction {entry.get('jurisdiction')!r}")
        if not entry.get("basis") or not entry.get("exit"):
            fail.append(f"{name}: missing basis/exit")
        if entry.get("version_spec") != deps[name]["version_spec"]:
            fail.append(
                f"{name}: version_spec drift register="
                f"{entry.get('version_spec')} manifest={deps[name]['version_spec']}"
            )
    counts = Counter(v.get("jurisdiction") for v in pkgs.values())
    baseline = register.get("baseline", {})
    debt = counts.get("US", 0) + counts.get("unknown", 0)
    if debt > baseline.get("us_plus_unknown", 0):
        fail.append(
            f"US+unknown debt grew: {debt} > baseline "
            f"{baseline.get('us_plus_unknown')}"
        )
    metrics = {
        "direct_deps": len(deps),
        "classified": len(pkgs),
        "by_jurisdiction": dict(sorted(counts.items())),
        "us_plus_unknown": debt,
        "baseline_us_plus_unknown": baseline.get("us_plus_unknown"),
    }
    return fail, metrics


def main():
    register = json.loads(
        (ROOT / "infra/apex-wave3/npm/register.json").read_text()
    )
    manifests = {m: json.loads((ROOT / m).read_text()) for m in MANIFESTS}
    if "--self-test" in sys.argv:
        cases = []
        r = copy.deepcopy(register)
        r["packages"].pop(next(iter(r["packages"])))
        cases.append(("unclassified", r, manifests))
        r = copy.deepcopy(register)
        r["packages"]["canary-stale-pkg"] = {
            "version_spec": "1", "jurisdiction": "EU-EEA",
            "basis": "x", "exit": "keep",
        }
        cases.append(("stale", r, manifests))
        m = copy.deepcopy(manifests)
        m["package.json"]["dependencies"]["canary-new-us-pkg"] = "1.0.0"
        cases.append(("new-dep", register, m))
        r = copy.deepcopy(register)
        for v in r["packages"].values():
            if v["jurisdiction"] == "EU-EEA":
                v["jurisdiction"] = "US"
                break
        cases.append(("debt-grew", r, manifests))
        for name, reg, man in cases:
            fail, _ = check(reg, man)
            print(f"canary {name}: {'CAUGHT' if fail else 'MISSED'} {fail[:1]}")
            if not fail:
                print("NPM_RATCHET_SELFTEST_FAIL")
                return 1
        print("NPM_RATCHET_SELFTEST_PASS")
        return 0
    fail, metrics = check(register, manifests)
    print(json.dumps(metrics, sort_keys=True))
    for f in fail:
        print("FAIL", f)
    print("NPM_RATCHET_FAIL" if fail else "NPM_RATCHET_PASS")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
