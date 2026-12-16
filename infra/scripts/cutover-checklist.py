#!/usr/bin/env python3
"""Exit/cutover go/no-go checklist — dry-run only, by construction.

Companion to docs/EXIT-CUTOVER-RUNBOOK.md. This tool has no network
imports, no provider client and no execute mode: it prints the ordered
plan, verifies that every repo path the runbook references still
exists, and judges a filled-in evidence file fail-closed (missing,
false, evidence-less or stale gate = NO-GO). It can never mutate
Neon, Vercel, DNS, Infomaniak or anything else; the cutover itself
stays a sequence of operator steps, each with its own akkoord.

Usage:
  cutover-checklist.py plan [--json]
  cutover-checklist.py verify-refs [--repo-root PATH]
  cutover-checklist.py check --state evidence.json [--now ISO8601]

Evidence file shape (one entry per gate id):
  {"ticket-ink": {"ok": true, "evidence": "ticket antwoord 2026-..",
                  "at": "2026-12-20T09:00:00+01:00"}, ...}
Exit codes: 0 = GO / refs ok, 1 = NO-GO / missing refs, 2 = usage/IO.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# (gate_id, phase, max_evidence_age_hours, description)
# Every gate is a blocker: there is no "warning" tier at cutover.
GATES = [
    ("ticket-ink", "dependencies", 24 * 14,
     "Infomaniak-ticket INK-WZY-83648-794 beantwoord en uitkomst verwerkt"),
    ("credential-delivered", "dependencies", 24 * 14,
     "App-credential rout-staging-automation via secure page geleverd en "
     "read-only geverifieerd (nooit in chat/git)"),
    ("quotas-ports", "dependencies", 24 * 7,
     "OpenStack-quota bewezen voldoende voor 2-node HA (ports-krapte "
     "expliciet uitgesloten), own-edge dual-stack zonder Octavia"),
    ("object-lock-proven", "dependencies", 24 * 7,
     "Ceph S3 Object Lock COMPLIANCE 30d op staging bewezen "
     "(expire tegen gelockt object faalt)"),
    ("staging-pinnacle-v4", "staging", 24,
     "compliance-gate --profile pinnacle PASS 0 fails op eu-staging via IPv4"),
    ("staging-pinnacle-v6", "staging", 24,
     "compliance-gate --profile pinnacle PASS 0 fails op eu-staging via IPv6"),
    ("staging-admin-gate", "staging", 24,
     "compliance-gate --profile admin PASS 0 fails + mTLS negatieve tests groen"),
    ("patroni-failover-drill", "staging", 24 * 7,
     "Patroni strict remote_apply failover-drill op staging: nul geackte "
     "rijen verloren, writes geblokkeerd tot fenced rejoin"),
    ("watchdog-proven", "staging", 24 * 7,
     "/dev/watchdog aanwezig en reset-gedrag gemeten op beide datanodes"),
    ("pitr-drill", "staging", 24 * 7,
     "pgBackRest PITR-drill geslaagd (rij-aantallen, hash-chain, RLS-probe), "
     "zonder productie-KEK's"),
    ("restore-drill-neon-copy", "staging", 24 * 7,
     "Dump/restore-fallback gemeten op echte Neon-kopie "
     "(scripts/pg18/cutover.sh verify groen, duur vastgelegd)"),
    ("logical-replication-lag", "data", 1,
     "Logische replicatie Neon->Swiss: replay_lag < 1s en "
     "latest_end_lsn == publisher-WAL, 3 samples 60s uit elkaar"),
    ("sequence-sync-plan", "data", 24,
     "Sequence-sync bewezen op staging: elke sequence > max(id) na sync"),
    ("rowcount-audit-baseline", "data", 1,
     "Rij-aantallen per tabel + audit-hash-chain-head baseline vastgelegd"),
    ("merkle-zero-drift", "data", 1,
     "Merkle-rijchecksum Neon vs Swiss exact 0 drift, identieke "
     "globale root (infra/neon-exit, NEON-EXIT-ENGINE.md)"),
    ("drain-under-5s", "data", 24 * 7,
     "Drain na write-freeze geoefend en gemeten < 5s tot exacte "
     "LSN-gelijkheid; overschrijding = abort R1, nooit verlengen"),
    ("mtls-scram-plus-15min", "data", 24,
     "Doel-auth bewezen: mTLS verify-full met 15-minuten OpenBao-PKI-"
     "cert (CN = dynamische gebruikersnaam) + SCRAM-SHA-256-PLUS "
     "(channel_binding=require) op een dynamische 15-min-lease van "
     "OpenBao, geen statische login/wachtwoord"),
    ("openbao-rewrap-zero", "data", 24,
     "OpenBao rewrap-sweep: legacy-tellingen 0 in alle tabellen, "
     "tweede sweep 0 wijzigingen (scripts/kek-rewrap.ts dry-run)"),
    ("storage-migrate-verified", "data", 24,
     "Storage-migratie geverifieerd: re-run 100% skip, 0 checksum-"
     "mismatches, 0 onopgeloste conflicten"),
    ("mail-staging-proven", "data", 24 * 7,
     "Mail staging bewezen: DKIM/SPF/DMARC/DANE/MTA-STS extern "
     "gevalideerd, bounce < 2%, complaint < 0.1%"),
    ("dane-dual-publish", "data", 24,
     "DANE dual-publish actief >= oude TTL + 3600s, 2 probes zien beide "
     "TLSA-records (dane_rollover.py plan)"),
    ("ttl-lowered-60", "dns", 24,
     "TTL rout.be/www/u/admin op 60s, bevestigd via 3 resolvers, "
     "minstens 24h voor T0 verlaagd"),
    ("dns-verify-staging", "dns", 24,
     "verify-dns-cutover.py --phase staging groen: A+AAAA pariteit, "
     "gelijke TTL, verwachte adres-sets"),
    ("caa-pinned", "dns", 24 * 7,
     "CAA accounturi + validationmethods=dns-01 gepind en geverifieerd"),
    ("dnssec-ds", "dns", 24 * 7,
     "DNSSEC AD + DS aanwezig op rout.be en admin-host (geen CNAME-gat)"),
    ("backup-pre-cutover", "ops", 24,
     "Pre-cutover back-up (Neon snapshot + pg_dump manifest) geverifieerd"),
    ("rollback-rehearsed", "ops", 24 * 7,
     "Rollback geoefend op staging binnen de drempels van het runbook"),
    ("secrets-rotated-plan", "ops", 24 * 7,
     "Secret-rotatieplan klaar: alles nieuw op doelhost, data-openende "
     "sleutels alleen via Transit-rewrap, niets gekopieerd uit Vercel"),
    ("comms-ready", "ops", 24,
     "Comms klaar: statusbericht, onderhoudsvenster, beslislog, rollen "
     "(operator/verifier/comms) benoemd"),
    ("freeze-window-akkoord", "ops", 24,
     "Expliciet akkoord van Jona voor dit venster + write-freeze, "
     "met stop-condities letterlijk vastgelegd"),
]

# Repo paths the runbook depends on. verify-refs fails if any vanish,
# so the runbook can never silently point at deleted tooling.
REPO_REFS = [
    "docs/EXIT-CUTOVER-RUNBOOK.md",
    "docs/SELFHOST-PG18-CUTOVER.md",
    "docs/SELFHOST.md",
    "docs/security/OPENBAO-TRANSIT.md",
    "docs/security/MAIL-EXIT-6A.md",
    "docs/security/STORAGE-EXIT-INFOMANIAK.md",
    "docs/security/DANE-MIRROR-7C.md",
    "docs/security/COMPLIANCE-GATE.md",
    "docs/security/ROUT-VERIFY.md",
    "docs/security/ADMIN-ISOLATION.md",
    "infra/postgres-ha/README.md",
    "infra/edge/README.md",
    "infra/dns/README.md",
    "infra/dns/zone.rout.be.json",
    "infra/scripts/dane_rollover.py",
    "infra/scripts/verify-dns-cutover.py",
    "scripts/pg18/cutover.sh",
    "scripts/pg18/backup-drill.sh",
    "scripts/kek-rewrap.ts",
    "scripts/storage-migrate.ts",
    "scripts/compliance-gate.ts",
    "scripts/verify-selfhost.ts",
    "tools/rout-verify/README.md",
    "deploy/openbao/policies/rout-kek-rewrap.hcl",
    "docs/security/NEON-EXIT-ENGINE.md",
    "docs/security/NEON-DECOMMISSION.md",
    "docs/security/ZK-ACTIVATION-REWRAP.md",
    "infra/neon-exit/neon_exit.py",
    "infra/neon-exit/merkle_checksum.py",
    "infra/neon-exit/pg_hba.conf.template",
    "deploy/openbao/policies/rout-db-lease.hcl",
]

PHASE_ORDER = ["dependencies", "staging", "data", "dns", "ops"]


def plan(as_json: bool) -> int:
    if as_json:
        print(json.dumps(
            [{"id": g, "phase": p, "max_age_hours": h, "description": d}
             for g, p, h, d in GATES], indent=2))
        return 0
    for phase in PHASE_ORDER:
        print(f"## {phase}")
        for gid, p, hours, desc in GATES:
            if p == phase:
                print(f"- [ ] {gid} (bewijs <= {hours}h oud): {desc}")
    print("\nAlle gates zijn blockers. Eén ontbrekend/verouderd bewijs = NO-GO.")
    return 0


def verify_refs(repo_root: Path) -> int:
    missing = [r for r in REPO_REFS if not (repo_root / r).is_file()]
    for ref in REPO_REFS:
        print(("OK   " if ref not in missing else "MISS ") + ref)
    if missing:
        print(f"verify-refs: {len(missing)} ontbrekend", file=sys.stderr)
        return 1
    print(f"verify-refs: {len(REPO_REFS)}/{len(REPO_REFS)} aanwezig")
    return 0


def parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp zonder timezone")
    return dt


def check(state_path: Path, now: datetime) -> int:
    try:
        state = json.loads(state_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"check: state onleesbaar: {exc}", file=sys.stderr)
        return 2
    if not isinstance(state, dict):
        print("check: state moet een JSON-object zijn", file=sys.stderr)
        return 2
    failures = []
    known = {g for g, _, _, _ in GATES}
    for unknown in sorted(set(state) - known):
        failures.append(f"{unknown}: onbekende gate-id (typo = NO-GO)")
    for gid, _phase, max_hours, _desc in GATES:
        entry = state.get(gid)
        if not isinstance(entry, dict):
            failures.append(f"{gid}: ontbreekt")
            continue
        if entry.get("ok") is not True:
            failures.append(f"{gid}: ok is niet true")
            continue
        evidence = entry.get("evidence")
        if not isinstance(evidence, str) or len(evidence.strip()) < 8:
            failures.append(f"{gid}: bewijs ontbreekt of te dun")
            continue
        try:
            at = parse_time(str(entry.get("at", "")))
        except ValueError:
            failures.append(f"{gid}: 'at' geen ISO8601 met timezone")
            continue
        age_hours = (now - at).total_seconds() / 3600
        if age_hours < 0:
            failures.append(f"{gid}: bewijs uit de toekomst")
        elif age_hours > max_hours:
            failures.append(
                f"{gid}: bewijs {age_hours:.1f}h oud, max {max_hours}h")
    if failures:
        print("NO-GO")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print(f"GO: {len(GATES)}/{len(GATES)} gates met vers bewijs")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--json", action="store_true")
    p_refs = sub.add_parser("verify-refs")
    p_refs.add_argument("--repo-root", default=None)
    p_check = sub.add_parser("check")
    p_check.add_argument("--state", required=True)
    p_check.add_argument("--now", default=None,
                         help="ISO8601, alleen voor tests/replay")
    args = parser.parse_args(argv)
    if args.cmd == "plan":
        return plan(args.json)
    if args.cmd == "verify-refs":
        root = (Path(args.repo_root) if args.repo_root
                else Path(__file__).resolve().parents[2])
        return verify_refs(root)
    now = (parse_time(args.now) if args.now
           else datetime.now(timezone.utc))
    return check(Path(args.state), now)


if __name__ == "__main__":
    sys.exit(main())
