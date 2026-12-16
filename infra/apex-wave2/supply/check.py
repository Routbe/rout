#!/usr/bin/env python3
"""Supply-chain ratchet: US-dependency register + cargo-vet baseline.

Fails when (a) a pinned image/binary in infra/supply-chain/pins.json
or a GitHub Action in .github/workflows is not classified in
register.json, (b) a crate appears in a Cargo.lock that is not in
the vet-baseline exemption list, or (c) the baseline lists crates
that no longer exist (baseline must shrink, never rot).  Exemptions
are unaudited debt, explicitly not approval; human audits land in
supply-chain/audits.toml and remove entries here.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FAIL = []


def fail(msg):
    FAIL.append(msg)
    print("FAIL", msg)


def main():
    register = json.loads((ROOT / "infra/apex-wave2/supply/register.json").read_text())
    pins = json.loads((ROOT / "infra/supply-chain/pins.json").read_text())
    for img in pins.get("images", []):
        if img["name"] not in register["images"]:
            fail("unregistered pinned image: %s" % img["name"])
        if "@sha256:" not in img.get("reference", ""):
            fail("pinned image without digest: %s" % img["name"])
    for b in pins.get("binaries", []):
        if b["name"] not in register["binaries"]:
            fail("unregistered pinned binary: %s" % b["name"])
        if not (b.get("sha256") or b.get("sha512")):
            fail("pinned binary without hash: %s" % b["name"])
    actions = set()
    for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
        for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})",
                             wf.read_text()):
            actions.add(m.group(1))
        for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(?! [0-9a-f]{40})(\S+)",
                             wf.read_text()):
            if not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                fail("action not SHA-pinned: %s@%s in %s"
                     % (m.group(1), m.group(2), wf.name))
    for a in sorted(actions):
        if a not in register["github_actions"]:
            fail("unregistered GitHub Action: %s" % a)
    baseline = json.loads(
        (ROOT / "infra/apex-wave2/supply/vet-baseline.json").read_text())
    total = 0
    for lock, entry in sorted(baseline["lockfiles"].items()):
        path = ROOT / lock
        if not path.exists():
            fail("baseline lockfile missing: %s" % lock)
            continue
        crates = sorted(set(re.findall(
            r'\[\[package\]\]\nname = "([^"]+)"', path.read_text())))
        total += len(crates)
        new = sorted(set(crates) - set(entry["crates"]))
        gone = sorted(set(entry["crates"]) - set(crates))
        if new:
            fail("unaudited new crates in %s: %s (audit or extend baseline "
                 "with review)" % (lock, ", ".join(new)))
        if gone:
            fail("stale baseline entries for %s: %s (shrink vet-baseline.json)"
                 % (lock, ", ".join(gone)))
        print(json.dumps({"lockfile": lock, "crates": len(crates),
                          "unaudited_exemptions": len(entry["crates"])}))
    us = sum(1 for v in register["images"].values()
             if v["jurisdiction"].startswith("US"))
    print(json.dumps({"pinned_images": len(pins.get("images", [])),
                      "us_images": us,
                      "pinned_binaries": len(pins.get("binaries", [])),
                      "github_actions": len(actions),
                      "total_crates_all_lockfiles": total}))
    if FAIL:
        print("SUPPLY_RATCHET_FAIL", len(FAIL))
        return 1
    print("SUPPLY_RATCHET_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
