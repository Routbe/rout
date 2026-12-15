"""Vercel-exit release engine proofs: manifest separation, SLSA
binding, canary promotion and subsecond auto-rollback.

Every negative is a refusal, not a warning: shared image/root/socket
directory, vault KEK on admin, non-reproducible build, unpinned
signing identity, witness quorum below 2, provenance drift, and each
canary gate failing on its own.
"""
import copy
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "release"))
import release_engine as engine  # noqa: E402

EXAMPLE = json.loads(
    (ROOT / "release" / "release-manifest.example.json").read_text())
GOOD_EVIDENCE = {
    "rout_verify_verdict": "pass",
    "compliance_failures": 0,
    "health_ok": True,
    "canary_requests": 5000,
    "canary_5xx": 0,
    "p99_ms": 180,
}


def mutated(fn):
    m = copy.deepcopy(EXAMPLE)
    fn(m)
    return m


class ManifestTest(unittest.TestCase):
    def test_example_manifest_validates(self):
        engine.validate_manifest(copy.deepcopy(EXAMPLE))
        self.assertEqual(len(engine.manifest_digest(EXAMPLE)), 64)

    def test_shared_image_digest_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"].update(
            digest=m["components"]["rout-app"]["digest"],
            build_digests=m["components"]["rout-app"]["build_digests"]))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_shared_dm_verity_root_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"].update(
            dm_verity_root_hash=m["components"]["rout-app"]
            ["dm_verity_root_hash"]))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_shared_runtime_socket_dir_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"].update(
            runtime_dir="/run/rout-app"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_legacy_shared_run_rout_refused(self):
        m = mutated(lambda m: m["components"]["rout-app"].update(
            runtime_dir="/run/rout"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_vault_kek_on_admin_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"]
                    ["secret_names"].append("ROUT_VAULT_KEK"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_psp_kek_on_admin_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"]
                    ["secret_names"].append("PSP_ENCRYPTION_KEY"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_non_allowlisted_shared_secret_name_refused(self):
        def fn(m):
            m["components"]["rout-app"]["secret_names"].append("STRIPE_SECRET_KEY")
            m["components"]["rout-admin"]["secret_names"].append("STRIPE_SECRET_KEY")
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(mutated(fn))

    def test_wrong_db_role_refused(self):
        m = mutated(lambda m: m["components"]["rout-admin"].update(
            db_role="rout_app"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_non_reproducible_build_refused(self):
        m = mutated(lambda m: m["components"]["rout-app"].update(
            build_digests=[m["components"]["rout-app"]["digest"],
                           "sha256:" + "9" * 64]))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_zero_placeholder_digest_refused(self):
        m = mutated(lambda m: m["components"]["rout-app"].update(
            digest="sha256:" + "0" * 64,
            build_digests=["sha256:" + "0" * 64] * 2))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_unpinned_signing_identity_refused(self):
        m = mutated(lambda m: m["signing"].update(
            cosign_identity="https://github.com/Routbe/rout/.github/"
                            "workflows/assurance.yml@refs/heads/feature"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_stored_signing_key_refused(self):
        m = mutated(lambda m: m["signing"].update(keyless=False))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_witness_quorum_below_two_refused(self):
        m = mutated(lambda m: m["tlog"].update(witness_quorum=1))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)

    def test_missing_component_refused(self):
        m = mutated(lambda m: m["components"].pop("rout-admin"))
        with self.assertRaises(engine.ReleaseError):
            engine.validate_manifest(m)


class ProvenanceTest(unittest.TestCase):
    def test_slsa_statement_binds_subjects_builder_commit(self):
        stmt = engine.slsa_provenance(copy.deepcopy(EXAMPLE))
        self.assertEqual(stmt["predicateType"],
                         "https://slsa.dev/provenance/v1")
        subjects = {s["name"]: s["digest"]["sha256"]
                    for s in stmt["subject"]}
        self.assertEqual(subjects["rout-app"], "1" * 64)
        self.assertEqual(subjects["rout-admin"], "2" * 64)
        self.assertEqual(
            stmt["predicate"]["runDetails"]["builder"]["id"],
            engine.BUILDER_ID)
        deps = stmt["predicate"]["buildDefinition"]["resolvedDependencies"]
        self.assertIn({"uri": "git+https://github.com/Routbe/rout",
                       "digest": {"gitCommit": EXAMPLE["commit"]}}, deps)
        engine.verify_provenance(copy.deepcopy(EXAMPLE), stmt)

    def test_provenance_drift_refused(self):
        stmt = engine.slsa_provenance(copy.deepcopy(EXAMPLE))
        stmt["subject"][0]["digest"]["sha256"] = "f" * 64
        with self.assertRaises(engine.ReleaseError):
            engine.verify_provenance(copy.deepcopy(EXAMPLE), stmt)

    def test_provenance_for_other_commit_refused(self):
        stmt = engine.slsa_provenance(copy.deepcopy(EXAMPLE))
        other = mutated(lambda m: m.update(commit="a" * 40))
        with self.assertRaises(engine.ReleaseError):
            engine.verify_provenance(other, stmt)


class CanaryTest(unittest.TestCase):
    def test_promotion_walks_the_steps(self):
        for current, nxt in zip(engine.CANARY_STEPS,
                                engine.CANARY_STEPS[1:]):
            d = engine.decide(current, dict(GOOD_EVIDENCE))
            self.assertEqual((d["action"], d["to_green_pct"]),
                             ("promote", nxt))

    def test_each_gate_failure_rolls_back_to_zero(self):
        failures = [
            {"rout_verify_verdict": "fail"},
            {"rout_verify_verdict": "warn"},
            {"compliance_failures": 1},
            {"health_ok": False},
            {"canary_5xx": 100},               # 2% >> 0.1%
            {"p99_ms": 5000},
            {"canary_requests": None},          # missing evidence
            {"compliance_failures": None},
        ]
        for patch in failures:
            evidence = {**GOOD_EVIDENCE, **patch}
            d = engine.decide(25, evidence)
            self.assertEqual((d["action"], d["to_green_pct"]),
                             ("rollback", 0), patch)
            self.assertTrue(d["reasons"], patch)

    def test_empty_evidence_rolls_back(self):
        d = engine.decide(5, {})
        self.assertEqual(d["action"], "rollback")

    def test_thin_evidence_holds_not_promotes(self):
        evidence = {**GOOD_EVIDENCE, "canary_requests": 10,
                    "canary_5xx": 0}
        d = engine.decide(1, evidence)
        self.assertEqual((d["action"], d["to_green_pct"]), ("hold", 1))

    def test_non_step_weight_refused(self):
        with self.assertRaises(engine.ReleaseError):
            engine.decide(37, dict(GOOD_EVIDENCE))
        with self.assertRaises(engine.ReleaseError):
            engine.render_rds(37)

    def test_rds_weights_and_surface_separation(self):
        rds = engine.render_rds(25)
        configs = {c["name"]: c for c in rds["resources"]}
        self.assertEqual(set(configs), {"public_routes", "admin_routes"})
        text = json.dumps(rds)
        # Public routes never name an admin cluster and vice versa.
        public = json.dumps(configs["public_routes"])
        admin = json.dumps(configs["admin_routes"])
        self.assertNotIn("rout_admin", public)
        self.assertNotIn('"app_blue"', admin)
        self.assertIn('"weight": 75', public)
        self.assertIn('"weight": 25', public)
        self.assertIn("/admin", public)  # blocked prefix stays blocked
        # Forwarding headers appear only as strip-list entries on
        # routes (HCM has no request_headers_to_remove field; real
        # Envoy validate proved the strip belongs here).
        for config in configs.values():
            self.assertEqual(
                config["@type"],
                "type.googleapis.com/envoy.config.route.v3"
                ".RouteConfiguration")
            for route in config["virtual_hosts"][0]["routes"]:
                self.assertIn("x-forwarded-for",
                              route["request_headers_to_remove"])
        self.assertNotIn("append", text.lower())

    def test_rollback_flip_is_subsecond_and_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            rds = Path(tmp) / "rds.json"
            engine.atomic_write(rds, engine.canonical_json(
                engine.render_rds(50)))
            start = time.monotonic()
            result = engine.apply_decision(
                50, {**GOOD_EVIDENCE, "health_ok": False}, rds)
            elapsed = time.monotonic() - start
            self.assertEqual(result["action"], "rollback")
            self.assertLess(elapsed, 1.0)
            self.assertTrue(result["within_rollback_budget"])
            on_disk = json.loads(rds.read_text())
            self.assertEqual(on_disk, engine.render_rds(0))
            # No tmp residue: the rename consumed it.
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["rds.json"])


if __name__ == "__main__":
    unittest.main()
