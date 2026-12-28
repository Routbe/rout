#!/usr/bin/env python3
"""cargo-vet debt ratchet (Apex wave3).

Exemptions in supply-chain/config.toml may only shrink from
the wave6 baseline (97; wave5 was 101, wave4 121, wave3 138),
ratcheted to 96 in night wave2 Task C (fips204 0.5.2 audited,
exemption removed), then to 22 on 2026-12-28 (task3 vet wave:
all 74 Tier 0 exemptions audited), then to 0 on 2026-12-28
(wave4 block3: all 22 Tier 1 exemptions audited, 0 exemptions
Tier 0+Tier 1), audits in
audits.toml may only grow from 142 (120 before block3; wave6 was
45, wave5 was 41), and no audited (crate, version) may simultaneously be
exempted. `cargo vet check --locked` itself runs in the
wave2 supply job; this is the anti-backslide guard.
--self-test proves the canaries bite.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MAX_EXEMPTIONS = 0
MIN_AUDITS = 142


def parse(text, section):
    out = []
    for m in re.finditer(
        r"\[\[" + section + r"\.([A-Za-z0-9_-]+)\]\]\n(.*?)(?=\n\[\[|\Z)",
        text,
        re.S,
    ):
        ver = re.search(r'version = "([^"]+)"', m.group(2))
        out.append((m.group(1), ver.group(1) if ver else None))
    return out


def check(config_text, audits_text):
    fail = []
    exemptions = parse(config_text, "exemptions")
    audits = parse(audits_text, "audits")
    if len(exemptions) > MAX_EXEMPTIONS:
        fail.append(f"exemptions grew: {len(exemptions)} > {MAX_EXEMPTIONS}")
    if len(audits) < MIN_AUDITS:
        fail.append(f"audits shrank: {len(audits)} < {MIN_AUDITS}")
    overlap = sorted(set(exemptions) & set(audits))
    if overlap:
        fail.append(f"audited yet exempted: {overlap}")
    metrics = {
        "exemptions": len(exemptions),
        "max_exemptions": MAX_EXEMPTIONS,
        "audits": len(audits),
        "min_audits": MIN_AUDITS,
        "audited_crates": sorted({a for a, _ in audits}),
        "distinct_exempted_crates": len({e for e, _ in exemptions}),
    }
    return fail, metrics


def main():
    base = ROOT / "crates/rout-crypto-core/supply-chain"
    config = (base / "config.toml").read_text()
    audits = (base / "audits.toml").read_text()
    if "--self-test" in sys.argv:
        cases = [
            ("exemption-grew",
             config + '\n[[exemptions.canary]]\nversion = "1"\n'
                      'criteria = "safe-to-deploy"\n', audits),
            ("audit-removed", config,
             re.sub(r"\[\[audits\.cfg-if\]\].*?(?=\n\[\[audits\.)",
                    "", audits, flags=re.S)),
            ("audited-yet-exempted",
             config + '\n[[exemptions.cfg-if]]\nversion = "1.0.5"\n'
                      'criteria = "safe-to-deploy"\n', audits),
        ]
        for name, cfg, aud in cases:
            fail, _ = check(cfg, aud)
            print(f"canary {name}: {'CAUGHT' if fail else 'MISSED'} {fail[:1]}")
            if not fail:
                print("VET_RATCHET_SELFTEST_FAIL")
                return 1
        print("VET_RATCHET_SELFTEST_PASS")
        return 0
    fail, metrics = check(config, audits)
    print(json.dumps(metrics, sort_keys=True))
    for f in fail:
        print("FAIL", f)
    print("VET_RATCHET_FAIL" if fail else "VET_RATCHET_PASS")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
