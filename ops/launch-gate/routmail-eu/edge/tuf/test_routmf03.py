#!/usr/bin/env python3
"""ROUT / Delplanche — ROUTMF03 verifier tests incl. negative cases."""
import copy
import hashlib
import unittest

from routmf03 import (Reject, canonical_payload, ed25519_sign_test_only,
                      ed25519_verify, key_id, verify, verify_target)

NOW = 1_800_000_000
SEED1 = bytes(range(32))
SEED2 = bytes(range(32, 64))
SEED_EVIL = b"\xee" * 32
BUNDLE = b"rout-static-bundle-v1"


def make_manifest(issued=NOW - 60, max_age=3600, version=7, signers=(SEED1,)):
    m = {
        "magic": "ROUTMF03",
        "version": version,
        "issued_at": issued,
        "max_age_seconds": max_age,
        "expires_at": issued + max_age,
        "targets": {
            "bundle.bin": {
                "sha256": hashlib.sha256(BUNDLE).hexdigest(),
                "size": len(BUNDLE),
            }
        },
        "signatures": [],
    }
    payload = canonical_payload(m)
    trust = {}
    for seed in signers:
        pub, sig = ed25519_sign_test_only(seed, payload)
        trust[key_id(pub)] = pub
        m["signatures"].append({"key_id": key_id(pub), "sig": sig.hex()})
    return m, trust


class TestRoutmf03(unittest.TestCase):
    def test_rfc8032_vector(self):
        # RFC 8032 TEST 1 (empty message).
        pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519_verify(pub, b"", sig))
        self.assertFalse(ed25519_verify(pub, b"x", sig))

    def test_valid_manifest_and_target(self):
        m, trust = make_manifest()
        verify(m, trust, threshold=1, now=NOW, last_seen_version=6)
        verify_target(m, "bundle.bin", BUNDLE)

    def test_anti_freeze_stale_issued_far_expiry(self):
        # Validly signed, expires far future, but issued long ago:
        # expires-issued > max_age is inconsistent AND age > max_age.
        m, trust = make_manifest(issued=NOW - 10 * 3600, max_age=3600)
        m["expires_at"] = NOW + 10 * 3600
        # Re-sign so ONLY freshness can reject it.
        m["signatures"] = []
        pub, sig = ed25519_sign_test_only(SEED1, canonical_payload(m))
        m["signatures"] = [{"key_id": key_id(pub), "sig": sig.hex()}]
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_anti_freeze_age_exceeds_max_age(self):
        m, trust = make_manifest(issued=NOW - 3601, max_age=3600)
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_max_age_policy_cap(self):
        m, trust = make_manifest(max_age=30 * 24 * 3600)
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_rollback_version(self):
        m, trust = make_manifest(version=7)
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW, last_seen_version=7)

    def test_future_issued(self):
        m, trust = make_manifest(issued=NOW + 3600)
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_expired(self):
        m, trust = make_manifest(issued=NOW - 7200, max_age=3600)
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_tampered_target_hash(self):
        m, trust = make_manifest()
        m["targets"]["bundle.bin"]["sha256"] = "0" * 64
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_tampered_version_after_signing(self):
        m, trust = make_manifest()
        m["version"] = 99
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_untrusted_signer(self):
        m, trust = make_manifest(signers=(SEED_EVIL,))
        _, real_trust = make_manifest()
        with self.assertRaises(Reject):
            verify(m, real_trust, 1, now=NOW)

    def test_threshold_two_of_two(self):
        m, trust = make_manifest(signers=(SEED1, SEED2))
        verify(m, trust, threshold=2, now=NOW)
        m1, trust1 = make_manifest(signers=(SEED1,))
        with self.assertRaises(Reject):
            verify(m1, trust1, threshold=2, now=NOW)

    def test_duplicate_signature_does_not_count_twice(self):
        m, trust = make_manifest(signers=(SEED1,))
        m["signatures"] = m["signatures"] * 2
        with self.assertRaises(Reject):
            verify(m, trust, threshold=2, now=NOW)

    def test_unknown_top_key(self):
        m, trust = make_manifest()
        m["backdoor"] = True
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_wrong_magic(self):
        m, trust = make_manifest()
        m["magic"] = "ROUTMF02"
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_unsafe_target_path(self):
        m, trust = make_manifest()
        m["targets"]["../etc/passwd"] = m["targets"].pop("bundle.bin")
        m["signatures"] = []
        pub, sig = ed25519_sign_test_only(SEED1, canonical_payload(m))
        m["signatures"] = [{"key_id": key_id(pub), "sig": sig.hex()}]
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)

    def test_target_bytes_mismatch(self):
        m, _ = make_manifest()
        with self.assertRaises(Reject):
            verify_target(m, "bundle.bin", b"tampered-bundle-v1")
        with self.assertRaises(Reject):
            verify_target(m, "missing.bin", BUNDLE)

    def test_bad_signature_hex(self):
        m, trust = make_manifest()
        m["signatures"][0]["sig"] = "zz"
        with self.assertRaises(Reject):
            verify(m, trust, 1, now=NOW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
