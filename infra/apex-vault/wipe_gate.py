#!/usr/bin/env python3
"""Neon wipe/decommission gate: refuse unless every sweep blocker is
zero and crypto-shred proof exists. Plan-only; never deletes anything.
Production wipe = crypto-shred (Transit keys/DEKs destroyed, 404
readback) -> provider deletion -> absence verification. File overwrite
proves nothing on SSD/CoW and is never claimed."""
import json, sys

REQUIRED_ZERO = ["rows_remaining", "objects_remaining", "snapshots_remaining",
                 "wal_segments_remaining", "api_keys_active", "branches_remaining"]

def evaluate(evidence):
    reasons = []
    for k in REQUIRED_ZERO:
        if evidence.get(k) != 0:
            reasons.append(f"{k}={evidence.get(k)!r} not zero")
    if evidence.get("crypto_shred_readback") != 404:
        reasons.append("crypto-shred 404 readback missing")
    if evidence.get("backup_restore_verified") is not True:
        reasons.append("blank DR restore not verified before wipe")
    if evidence.get("explicit_akkoord") is not True:
        reasons.append("explicit akkoord missing")
    return reasons

if __name__ == "__main__":
    ev = json.load(open(sys.argv[1])) if len(sys.argv) > 1 else {}
    reasons = evaluate(ev)
    if reasons:
        print("WIPE REFUSED: " + "; ".join(reasons)); sys.exit(2)
    print("WIPE GATE GO (plan-only, execution is a separate akkoord)")
