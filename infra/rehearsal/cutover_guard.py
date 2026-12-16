"""Cutover guard: Merkle tamper-abort, DR RPO/RTO, wipe verification.

Fail-closed: any 1-bit difference between source and target row sets aborts
the cutover (decision=ABORT, exit 2). No live DB access here: inputs are
exported (pk,row_hash) files produced by infra/neon-exit/merkle_checksum.py.
"""
import hashlib, json, os, sys


def merkle_root(rows: list[tuple[str, str]]) -> str:
    leaves = sorted(hashlib.sha256(f"{pk}\x00{h}".encode()).digest()
                      for pk, h in rows)
    if not leaves:
        return hashlib.sha256(b"empty").hexdigest()
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [hashlib.sha256(leaves[i] + leaves[i + 1]).digest()
                  for i in range(0, len(leaves), 2)]
    return leaves[0].hex()


def compare(source, target) -> dict:
    src, tgt = dict(source), dict(target)
    drift = sorted(pk for pk in set(src) | set(tgt) if src.get(pk) != tgt.get(pk))
    ok = not drift and merkle_root(source) == merkle_root(target)
    return {"decision": "GO" if ok else "ABORT", "drift_pks": drift[:50],
            "drift_count": len(drift), "source_root": merkle_root(source),
            "target_root": merkle_root(target), "rows": len(source)}


def rpo_rto(manifest: dict) -> dict:
    """manifest: last_backup_epoch, incident_epoch, restore_done_epoch,
    wal_archived_until_epoch. Returns measured RPO/RTO seconds."""
    rpo = manifest["incident_epoch"] - manifest["wal_archived_until_epoch"]
    rto = manifest["restore_done_epoch"] - manifest["incident_epoch"]
    return {"rpo_seconds": rpo, "rto_seconds": rto,
            "rpo_ok": rpo <= manifest.get("rpo_budget_s", 60),
            "rto_ok": rto <= manifest.get("rto_budget_s", 3600)}


def wipe_file(path: str, passes: int = 3) -> dict:
    """Overwrite-then-unlink a rehearsal file and verify absence.
    GAP: on CoW/SSD/NVMe this does not prove physical erasure; production
    wipe = crypto-shredding (key destruction) + provider deletion proof."""
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for p in range(passes):
            f.seek(0)
            f.write(os.urandom(size) if p else b"\x00" * size)
            f.flush(); os.fsync(f.fileno())
    os.unlink(path)
    return {"wiped_bytes": size, "passes": passes,
            "absent_after": not os.path.exists(path)}


if __name__ == "__main__":
    src = [tuple(l.rstrip("\n").split("\t")) for l in open(sys.argv[1])]
    tgt = [tuple(l.rstrip("\n").split("\t")) for l in open(sys.argv[2])]
    verdict = compare(src, tgt)
    print(json.dumps(verdict, indent=2))
    sys.exit(0 if verdict["decision"] == "GO" else 2)
