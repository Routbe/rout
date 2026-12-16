"""Vercel-exit rollback + decommission state machine (plan-only by default).

Refuses --execute without an akkoord file naming the exact step; even then
this script only *prints* the commands for the operator/approved chain --
it never calls Vercel/DNS APIs itself. Rollback trigger is a pure function
of gate evidence (missing evidence => rollback), mirroring release_engine.
"""
import argparse, json, os, sys

ROLLBACK_STEPS = [
    "freeze: stop canary promotion, set Envoy RDS green weight 0",
    "dns: restore rout.be/rout.dlp.li records to Vercel targets (TTL already lowered at T-72h)",
    "verify: rout-verify --profile current + --profile admin PASS, passkey 200",
    "db: keep Neon as writer (no reverse replication needed if cutover not passed drain point)",
    "post: incident note with gate evidence attached; no decommission steps run",
]
DECOMMISSION_STEPS = [  # only after 7d stable on sovereign stack + separate akkoord
    "T+7d: export Vercel env var NAMES (never values) + domain list to evidence",
    "T+7d: remove rout/rout-admin domains from Vercel projects",
    "T+14d: delete Vercel projects rout + rout-admin; verify gone via API list",
    "T+14d: revoke Vercel tokens used by CI; rotate any secret that ever lived there",
    "T+30d: Neon project crypto-wipe per NEON-DECOMMISSION.md (separate akkoord)",
]


def decide(evidence: dict) -> dict:
    required = ["gates_pass", "passkey_200", "soak_go", "merkle_zero_drift"]
    missing = [k for k in required if evidence.get(k) is not True]
    return {"decision": "ROLLBACK" if missing else "STAY",
            "missing_or_failed": missing,
            "steps": ROLLBACK_STEPS if missing else []}


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--evidence", help="JSON file with gate booleans")
    a.add_argument("--decommission-plan", action="store_true")
    a.add_argument("--execute", action="store_true")
    args = a.parse_args()
    if args.execute:
        print("REFUSED: execution belongs to the approved chain with Jona akkoord; "
              "this tool is plan-only.", file=sys.stderr)
        sys.exit(3)
    if args.decommission_plan:
        print(json.dumps({"decommission_steps": DECOMMISSION_STEPS,
                          "requires": "7d stable + separate akkoord per step"}, indent=2))
    else:
        ev = json.load(open(args.evidence)) if args.evidence else {}
        print(json.dumps(decide(ev), indent=2))
