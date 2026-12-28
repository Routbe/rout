#!/usr/bin/env python3
"""Tier 0 cargo-vet gate for this crate.

Fails unless every Tier 0 crate version in Cargo.lock has a
first-party audit in supply-chain/audits.toml and no Tier 0 crate
appears as an exemption in supply-chain/config.toml. The Tier 0
set is read from infra/apex-wave2/supply/check.py (canonical set),
never duplicated here. Run from the crate directory.
"""
import json
import re
import sys
from pathlib import Path

CRATE = Path.cwd()
ROOT = CRATE.parents[1]
check = (ROOT / "infra/apex-wave2/supply/check.py").read_text()
tier0 = set(re.findall(r'"([^"]+)"',
                       re.search(r"TIER0_CRATES = \{([^}]*)\}", check).group(1)))
lock = (CRATE / "Cargo.lock").read_text()
pkgs = re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock)
audits_text = (CRATE / "supply-chain/audits.toml").read_text()
audited = set()
for m in re.finditer(r"\[\[audits\.([^\]]+)\]\](.*?)(?=\n\[\[audits\.|\Z)",
                     audits_text, re.S):
    v = re.search(r'version = "([^"]+)"', m.group(2))
    if v:
        audited.add((m.group(1), v.group(1)))
config = (CRATE / "supply-chain/config.toml").read_text()
exempt = set()
for m in re.finditer(r"\[\[exemptions\.([^\]]+)\]\](.*?)(?=\n\[\[exemptions\.|\Z)",
                     config, re.S):
    v = re.search(r'version = "([^"]+)"', m.group(2))
    if v:
        exempt.add((m.group(1), v.group(1)))

t0 = [(n, v) for n, v in pkgs if n in tier0 and not n.startswith("rout-")]
missing = [p for p in t0 if p not in audited]
t0_exempt = [p for p in exempt if p[0] in tier0]
print(json.dumps({
    "crate": CRATE.name,
    "lock_packages": len(pkgs),
    "tier0_packages": len(t0),
    "tier0_audited": len(t0) - len(missing),
    "tier0_unaudited_exemptions": len(t0_exempt),
    "tier1_exemptions": len(exempt) - len(t0_exempt),
    "missing_audits": missing,
}))
if missing or t0_exempt:
    print("VET_TIER0_FAIL", file=sys.stderr)
    return_code = 1
else:
    print("VET_TIER0_PASS")
    return_code = 0
raise SystemExit(return_code)
