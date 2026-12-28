#!/usr/bin/env python3
"""Negative-first tests for the schema-3 binary rout-manifest.py.

Synthetic keys/signatures of exact FIPS 204 / RFC 8032 lengths:
these prove frame structure, chaining and grant refusals, never
signature validity (no verifier exists in stdlib). The body
digest vector is shared with the Rust crate
(frame_digest_matches_python_foundation), so Python and Rust
encoders are pinned byte-identical.
"""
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
    body = rm.build_frame_body(
        epoch, generation, prev or sha("genesis"), next_key or sha("next"),
        {"scripts/rout-pull.py": sha("pull")},
        f"ed-{epoch}".encode(), f"pq-{epoch}".encode(),
        bytes([ed_fill]) * 32, bytes([pq_fill]) * 1952)
    return body + bytes([ed_fill]) * 64 + bytes([pq_fill]) * 3309


base = manifest()
check("valid hybrid frame", lambda: rm.validate_manifest(base), True)

# Shared Python/Rust digest vector.
vector_body = rm.build_frame_body(
    1, 60, "bb" * 32, "cc" * 32, {"scripts/rout-pull.py": "aa" * 32},
    b"ed-1", b"pq-1", bytes([7]) * 32, bytes([9]) * 1952)
check("frame digest vector matches Rust",
      lambda: (_ for _ in ()).throw(rm.ManifestRefused())
      if hashlib.sha256(vector_body).hexdigest()
      != "7cda126aa377bc15e89327af9d54532de61b1a5645265469d22c33c0a28c3a3d"
      else None, True)


def mutated(offset, value):
    frame = bytearray(base)
    frame[offset] = value
    return bytes(frame)


for name, frame in [
    ("schema-2 JSON downgrade", b'{"schema":2,"epoch":1}'),
    ("missing ml-dsa leg (truncated)", base[:-3309]),
    ("missing ed25519 leg (truncated)", base[:-(64 + 3309)]),
    ("trailing byte", base + b"\x00"),
    ("schema byte 2", mutated(9, 2)),
    ("reserved non-zero", mutated(11, 1)),
    ("checkpoint epoch mismatch", mutated(35, 2)),
    ("zero epoch", mutated(19, 0)),
    ("bad magic", mutated(0, ord("X"))),
]:
    check(name, lambda frame=frame: rm.validate_manifest(frame), False)

for name, fn in [
    ("path traversal file", lambda: rm.build_frame_body(
        1, 60, sha("g"), sha("n"), {"../etc/passwd": sha("x")},
        b"ed-1", b"pq-1", bytes(32), bytes(1952))),
    ("unsorted files", lambda: rm.build_frame_body(
        1, 60, sha("g"), sha("n"),
        {"b.py": sha("b"), "a.py": sha("a")},
        b"ed-1", b"pq-1", bytes(32), bytes(1952))),
    ("bad file digest", lambda: rm.build_frame_body(
        1, 60, sha("g"), sha("n"), {"a.py": "zz"},
        b"ed-1", b"pq-1", bytes(32), bytes(1952))),
    ("same kid both legs", lambda: rm.build_frame_body(
        1, 60, sha("g"), sha("n"), {"a.py": sha("a")},
        b"same", b"same", bytes(32), bytes(1952))),
    ("short ml-dsa public key", lambda: rm.build_frame_body(
        1, 60, sha("g"), sha("n"), {"a.py": sha("a")},
        b"ed-1", b"pq-1", bytes(32), bytes(1951))),
    ("bool epoch", lambda: rm.build_frame_body(
        True, 60, sha("g"), sha("n"), {"a.py": sha("a")},
        b"ed-1", b"pq-1", bytes(32), bytes(1952))),
]:
    check(name, fn, False)

# Epoch advance: pre-commit epoch-2 keys in epoch-1 checkpoint.
next_keys = rm.epoch_key_hash(bytes([11]) * 32, bytes([13]) * 1952)
epoch1 = manifest(next_key=next_keys)
epoch2 = manifest(epoch=2, generation=61, ed_fill=11, pq_fill=13,
                  prev=rm.validate_manifest(epoch1))
check("epoch advance +1 chained + pre-committed",
      lambda: rm.validate_checkpoint_advance(epoch1, epoch2), True)
gap = manifest(epoch=3, generation=62, ed_fill=11, pq_fill=13,
               prev=rm.validate_manifest(epoch1))
check("epoch gap refused",
      lambda: rm.validate_checkpoint_advance(epoch1, gap), False)
replay = manifest(epoch=1, generation=61, ed_fill=11, pq_fill=13,
                  prev=rm.validate_manifest(epoch1))
check("epoch replay refused",
      lambda: rm.validate_checkpoint_advance(epoch1, replay), False)
swapped = manifest(epoch=2, generation=61, ed_fill=21, pq_fill=23,
                   prev=rm.validate_manifest(epoch1))
check("uncommitted next keys refused",
      lambda: rm.validate_checkpoint_advance(epoch1, swapped), False)
unchained = manifest(epoch=2, generation=61, ed_fill=11, pq_fill=13,
                     prev=sha("other"))
check("broken checkpoint chain refused",
      lambda: rm.validate_checkpoint_advance(epoch1, unchained), False)

# Single-use write-only upload grants (binary record).
record = rm.build_grant_record(
    sha("grant-token"), "rout_overlay_internal", sha("object"), 512, 2000)
grant = dict(presented="grant-token", method="PUT",
             slot="rout_overlay_internal", sha256=sha("object"),
             size=512, now=1000)
check("valid grant", lambda: rm.validate_upload_grant(record, **grant), True)
used = rm.build_grant_record(
    sha("grant-token"), "rout_overlay_internal", sha("object"), 512, 2000,
    used_at=1500)
for name, rec, kwargs in [
    ("second use", used, grant),
    ("GET read-back", record, {**grant, "method": "GET"}),
    ("DELETE", record, {**grant, "method": "DELETE"}),
    ("wrong slot", record, {**grant, "slot": "rout_overlay_audit"}),
    ("wrong object", record, {**grant, "sha256": sha("other")}),
    ("wrong size", record, {**grant, "size": 513}),
    ("expired", record, {**grant, "now": 2000}),
    ("ttl too long", rm.build_grant_record(
        sha("grant-token"), "rout_overlay_internal", sha("object"), 512,
        1000 + 3601), grant),
    ("wrong token", record, {**grant, "presented": "nope"}),
    ("JSON record downgrade", b'{"token_sha256":"x"}', grant),
    ("trailing byte record", record + b"\x00", grant),
]:
    check(name, lambda rec=rec, kwargs=kwargs:
          rm.validate_upload_grant(rec, **kwargs), False)

if failures:
    print("MANIFEST FOUNDATION TESTS FAILED:", "; ".join(failures))
    sys.exit(1)
print("MANIFEST FOUNDATION TESTS PASS")
