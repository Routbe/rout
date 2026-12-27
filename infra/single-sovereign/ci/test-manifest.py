#!/usr/bin/env python3
"""Negative-first tests for rout-manifest.py foundation.

Synthetic keys/signatures of exact FIPS 204 / RFC 8032 lengths:
these prove schema, chaining and grant refusals, never signature
validity (no verifier exists in stdlib; see rout-manifest.py).
"""
import base64
import copy
import hashlib
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "rout_manifest", ROOT / "scripts" / "rout-manifest.py")
rm = importlib.util.module_from_spec(spec)
sys.modules["rout_manifest"] = rm
spec.loader.exec_module(rm)

b64 = lambda n, fill=7: base64.b64encode(bytes([fill]) * n).decode()
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
failures = []


def check(name, fn, should_pass):
    try:
        fn()
        ok = should_pass
    except rm.ManifestRefused:
        ok = not should_pass
    print(("ok  " if ok else "FAIL"), name)
    if not ok:
        failures.append(name)


def manifest(epoch=1, generation=60, ed_fill=7, pq_fill=9,
             prev=None, next_key=None):
    return {
        "schema": 2,
        "epoch": epoch,
        "generation": generation,
        "files": {"scripts/rout-pull.py": "sha256:" + sha("pull")},
        "checkpoint": {
            "epoch": epoch,
            "prev_checkpoint_sha256": prev or sha("genesis"),
            "next_epoch_key_sha256": next_key or sha("next"),
        },
        "signatures": {
            "ed25519": {"kid": f"ed-{epoch}", "public_key": b64(32, ed_fill),
                        "signature": b64(64, ed_fill)},
            "ml_dsa_65": {"kid": f"pq-{epoch}", "public_key": b64(1952, pq_fill),
                          "signature": b64(3309, pq_fill)},
        },
    }


base = manifest()
check("valid hybrid manifest", lambda: rm.validate_manifest(base), True)
check("canonical digest stable",
      lambda: (_ for _ in ()).throw(rm.ManifestRefused())
      if rm.canonical_digest(base) != rm.validate_manifest(base) else None, True)

for name, mutate in [
    ("missing ml-dsa leg (downgrade)", lambda m: m["signatures"].pop("ml_dsa_65")),
    ("missing ed25519 leg (downgrade)", lambda m: m["signatures"].pop("ed25519")),
    ("short ed25519 signature", lambda m: m["signatures"]["ed25519"].update(signature=b64(63))),
    ("short ml-dsa public key", lambda m: m["signatures"]["ml_dsa_65"].update(public_key=b64(1951))),
    ("same kid both legs", lambda m: m["signatures"]["ml_dsa_65"].update(kid="ed-1")),
    ("schema 1", lambda m: m.update(schema=1)),
    ("extra key", lambda m: m.update(extra=True)),
    ("path traversal file", lambda m: m.update(files={"../etc/passwd": "sha256:" + sha("x")})),
    ("bad file digest", lambda m: m.update(files={"a.py": "sha256:zz"})),
    ("checkpoint epoch mismatch", lambda m: m["checkpoint"].update(epoch=2)),
    ("bool epoch", lambda m: m.update(epoch=True)),
]:
    mutated = copy.deepcopy(base)
    mutate(mutated)
    check(name, lambda mutated=mutated: rm.validate_manifest(mutated), False)

# Epoch advance: pre-commit epoch-2 keys in epoch-1 checkpoint.
next_keys = rm.epoch_key_hash(b64(32, 11), b64(1952, 13))
epoch1 = manifest(next_key=next_keys)
epoch2 = manifest(epoch=2, generation=61, ed_fill=11, pq_fill=13,
                  prev=rm.canonical_digest(epoch1))
check("epoch advance +1 chained + pre-committed",
      lambda: rm.validate_checkpoint_advance(epoch1, epoch2), True)
gap = manifest(epoch=3, generation=62, ed_fill=11, pq_fill=13,
               prev=rm.canonical_digest(epoch1))
check("epoch gap refused", lambda: rm.validate_checkpoint_advance(epoch1, gap), False)
replay = manifest(epoch=1, generation=61, ed_fill=11, pq_fill=13,
                  prev=rm.canonical_digest(epoch1))
check("epoch replay refused", lambda: rm.validate_checkpoint_advance(epoch1, replay), False)
swapped = manifest(epoch=2, generation=61, ed_fill=21, pq_fill=23,
                   prev=rm.canonical_digest(epoch1))
check("uncommitted next keys refused",
      lambda: rm.validate_checkpoint_advance(epoch1, swapped), False)
unchained = manifest(epoch=2, generation=61, ed_fill=11, pq_fill=13,
                     prev=sha("other"))
check("broken checkpoint chain refused",
      lambda: rm.validate_checkpoint_advance(epoch1, unchained), False)

# Single-use write-only upload grants.
record = {
    "token_sha256": sha("grant-token"),
    "slot": "rout_overlay_internal",
    "sha256": sha("object"),
    "size": 512,
    "expires_at": 2000,
    "used_at": None,
}
grant = dict(presented="grant-token", method="PUT",
             slot="rout_overlay_internal", sha256=sha("object"),
             size=512, now=1000)
check("valid grant", lambda: rm.validate_upload_grant(record, **grant), True)
for name, rec, kwargs in [
    ("second use", {**record, "used_at": 1500}, grant),
    ("GET read-back", record, {**grant, "method": "GET"}),
    ("DELETE", record, {**grant, "method": "DELETE"}),
    ("wrong slot", record, {**grant, "slot": "rout_overlay_audit"}),
    ("wrong object", record, {**grant, "sha256": sha("other")}),
    ("wrong size", record, {**grant, "size": 513}),
    ("expired", record, {**grant, "now": 2000}),
    ("ttl too long", {**record, "expires_at": 1000 + 3601}, grant),
    ("wrong token", record, {**grant, "presented": "nope"}),
]:
    check(name, lambda rec=rec, kwargs=kwargs: rm.validate_upload_grant(rec, **kwargs), False)

if failures:
    print("MANIFEST FOUNDATION TESTS FAILED:", "; ".join(failures))
    sys.exit(1)
print("MANIFEST FOUNDATION TESTS PASS")
