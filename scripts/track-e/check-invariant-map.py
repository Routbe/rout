#!/usr/bin/env python3
"""Fail CI if any invariant claim loses its evidence (ROUT / Delplanche).
Checks: map parses, ids unique, every evidence path exists and contains
the needle, every evidence kind is one of kani/tla/seccomp/fuzz/ci-test,
and all five kinds are actually used (no kind claimed but absent)."""
import json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MAP = ROOT / "docs/track-e-enclave-audit-avif/invariant-map.json"
KINDS = {"kani", "tla", "seccomp", "fuzz", "ci-test"}

def main() -> int:
    doc = json.loads(MAP.read_text())
    claims = doc["claims"]
    ids = [c["id"] for c in claims]
    assert len(ids) == len(set(ids)), "duplicate claim ids"
    used = set()
    for c in claims:
        assert c["evidence"], f"{c['id']}: no evidence"
        for ev in c["evidence"]:
            assert ev["kind"] in KINDS, f"{c['id']}: bad kind {ev['kind']}"
            used.add(ev["kind"])
            p = ROOT / ev["path"]
            assert p.exists(), f"{c['id']}: missing {ev['path']}"
            assert ev["needle"] in p.read_text(errors="replace"), \
                f"{c['id']}: needle {ev['needle']!r} not in {ev['path']}"
    assert used == KINDS, f"evidence kinds missing: {KINDS - used}"
    assert doc["hardware_claim"] is False
    print(f"invariant-map OK: {len(claims)} claims, kinds={sorted(used)}")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        raise SystemExit(1)
