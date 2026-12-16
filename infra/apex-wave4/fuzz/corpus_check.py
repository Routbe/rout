#!/usr/bin/env python3
"""Committed fuzz corpus manifest ratchet (Apex wave4).

The committed corpus is seeds only (coverage corpus is
regenerated per CI run; local -merge=1 minimization of the wave4
targets produced 540 CMS files / 6.0 MB and 293 DPoP files from
91 s of fuzzing, too large and too churny to commit). This check
keeps the seed set honest: every seed file under
crates/rout-crypto-core/fuzz/corpus must be listed in
manifest.json with exact size + sha256, no duplicates, no
unlisted files, per-target seed count and total bytes capped.
Canaries prove drift is caught.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CORPUS = ROOT / "crates/rout-crypto-core/fuzz/corpus"
MANIFEST = Path(__file__).with_name("manifest.json")
MAX_SEEDS_PER_TARGET = 8
MAX_TOTAL_BYTES = 65536


def scan(corpus):
    out = {}
    if corpus.exists():
        for target in sorted(p for p in corpus.iterdir() if p.is_dir()):
            for seed in sorted(p for p in target.iterdir() if p.is_file()):
                data = seed.read_bytes()
                out[f"{target.name}/{seed.name}"] = {
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
    return out


def check(manifest, scanned):
    fail = []
    listed = manifest.get("seeds", {})
    for name in sorted(set(scanned) - set(listed)):
        fail.append(f"unlisted seed: {name}")
    for name in sorted(set(listed) - set(scanned)):
        fail.append(f"missing seed: {name}")
    for name in sorted(set(scanned) & set(listed)):
        if scanned[name] != listed[name]:
            fail.append(f"seed drift: {name} {scanned[name]} != {listed[name]}")
    seen = {}
    for name, meta in scanned.items():
        if meta["sha256"] in seen:
            fail.append(f"duplicate seed content: {name} == {seen[meta['sha256']]}")
        seen[meta["sha256"]] = name
    per_target = {}
    for name in scanned:
        per_target[name.split("/")[0]] = per_target.get(name.split("/")[0], 0) + 1
    for target, count in per_target.items():
        if count > MAX_SEEDS_PER_TARGET:
            fail.append(f"{target}: {count} seeds > cap {MAX_SEEDS_PER_TARGET}")
    total = sum(m["bytes"] for m in scanned.values())
    if total > MAX_TOTAL_BYTES:
        fail.append(f"corpus {total} bytes > cap {MAX_TOTAL_BYTES}")
    metrics = {
        "seeds": len(scanned),
        "targets": len(per_target),
        "total_bytes": total,
        "per_target": dict(sorted(per_target.items())),
    }
    return fail, metrics


def main():
    manifest = json.loads(MANIFEST.read_text())
    scanned = scan(CORPUS)
    if "--self-test" in sys.argv:
        cases = []
        s = copy.deepcopy(scanned)
        s["fuzz_canary/seed-x"] = {"bytes": 1, "sha256": "0" * 64}
        cases.append(("unlisted", manifest, s))
        m = copy.deepcopy(manifest)
        first = next(iter(m["seeds"]))
        m["seeds"][first]["sha256"] = "f" * 64
        cases.append(("drift", m, scanned))
        s = copy.deepcopy(scanned)
        names = list(s)
        s[names[1]] = dict(s[names[0]])
        m = copy.deepcopy(manifest)
        m["seeds"][names[1]] = dict(m["seeds"][names[0]])
        cases.append(("duplicate", m, s))
        for name, man, sc in cases:
            fail, _ = check(man, sc)
            print(f"canary {name}: {'CAUGHT' if fail else 'MISSED'} {fail[:1]}")
            if not fail:
                print("CORPUS_MANIFEST_SELFTEST_FAIL")
                return 1
        print("CORPUS_MANIFEST_SELFTEST_PASS")
        return 0
    fail, metrics = check(manifest, scanned)
    print(json.dumps(metrics, sort_keys=True))
    for f in fail:
        print("FAIL", f)
    print("CORPUS_MANIFEST_FAIL" if fail else "CORPUS_MANIFEST_PASS")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
