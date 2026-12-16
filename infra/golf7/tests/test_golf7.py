#!/usr/bin/env python3
"""Golf 7 unit tests: dc4 discovery (fixtures), allowlist refusal,
redaction, portability arithmetic, artefact sign/verify + tamper.
Stdlib only; no network, no cloud, no credentials."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GOLF7 = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(GOLF7, "dc4"))
sys.path.insert(0, os.path.join(GOLF7, "portability"))
import discovery  # noqa: E402


class TestDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        rc = discovery.main([
            "--fixture-dir", os.path.join(GOLF7, "dc4", "fixtures"),
            "--out-dir", self.tmp,
        ])
        self.assertEqual(rc, 0)
        self.tfvars = json.load(open(os.path.join(self.tmp, "dc4.auto.tfvars.json")))
        self.raw = open(os.path.join(self.tmp, "dc4-discovery.json")).read()
        self.matrix = open(os.path.join(self.tmp, "DECISION-MATRIX.md")).read()

    def test_source_is_fixture_labelled(self):
        self.assertEqual(json.loads(self.raw)["source"], "fixture")
        self.assertIn("FIXTURE/MOCK", self.matrix)

    def test_permanent_flavors_capped_at_8gb(self):
        self.assertEqual(
            self.tfvars["dc4_permanent_flavors_le_8gb"],
            ["a2-ram4-disk50-perf1", "a4-ram8-disk20-perf1"],
        )

    def test_runner_flavor_found(self):
        self.assertEqual(self.tfvars["dc4_tamarin104_runner_flavors"],
                         ["a8-ram32-disk50-perf1"])

    def test_ticket_gaps_are_null_not_guessed(self):
        for key in ("dc4_vrrp_allowed_address_pairs", "dc4_private_mtu",
                    "dc4_virtio_xdp_native", "dc4_fip_antiddos_udp443",
                    "dc4_vtpm_sev_snp", "dc4_object_storage_cidrs",
                    "dc4_outbound_tcp25_ptr"):
            self.assertIsNone(self.tfvars[key], key)
            self.assertIn("GAP", self.matrix)

    def test_secrets_and_ids_redacted(self):
        self.assertNotIn("fixture-secret-must-be-redacted", self.raw)
        self.assertNotIn("fixture-project", self.raw)
        self.assertIn("REDACTED", self.raw)

    def test_allowlist_refuses_mutations(self):
        for bad in (["server", "create"], ["flavor", "delete"],
                    ["network", "set"], ["floating", "ip", "create"]):
            with self.assertRaises(SystemExit):
                discovery.check_allowed(bad)
        for good in (["flavor", "list", "--long"], ["quota", "show"],
                     ["availability", "zone", "list", "--compute"]):
            self.assertTrue(discovery.check_allowed(good))

    def test_unmarked_fixture_refused(self):
        bad = tempfile.mkdtemp()
        for section in discovery.SECTIONS:
            with open(os.path.join(bad, f"{section}.json"), "w") as fh:
                json.dump({"data": []}, fh)
        with self.assertRaises(SystemExit):
            discovery.main(["--fixture-dir", bad, "--out-dir", tempfile.mkdtemp()])


class TestPortability(unittest.TestCase):
    def test_check_passes_and_cx33_not_orderable(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(GOLF7, "portability", "check.py")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NOT orderable", proc.stdout)


class TestArtefactSigning(unittest.TestCase):
    def test_sign_verify_and_tamper_refusal(self):
        if subprocess.run(["which", "openssl"], capture_output=True).returncode != 0:
            self.skipTest("openssl ontbreekt")
        tmp = tempfile.mkdtemp()
        art = os.path.join(tmp, "artefacts")
        os.makedirs(art)
        with open(os.path.join(art, "summary.txt"), "w") as fh:
            fh.write("52/52 fixture summary\n")
        key, pub = os.path.join(tmp, "key.pem"), os.path.join(tmp, "pub.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                        "-out", key], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout",
                        "-out", pub], check=True, capture_output=True)
        kit = os.path.join(GOLF7, "tamarin104")
        subprocess.run([os.path.join(kit, "sign-artefacts.sh"), art, key],
                       check=True, capture_output=True)
        ok = subprocess.run([os.path.join(kit, "verify-artefacts.sh"), art, pub],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        with open(os.path.join(art, "summary.txt"), "a") as fh:
            fh.write("tamper\n")
        bad = subprocess.run([os.path.join(kit, "verify-artefacts.sh"), art, pub],
                             capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0, "tamper must be refused")


class TestKitInvariants(unittest.TestCase):
    def test_deadman_and_pins_present(self):
        kit = os.path.join(GOLF7, "tamarin104")
        run = open(os.path.join(kit, "run.sh")).read()
        self.assertIn("DEADMAN_MIN=90", run)
        self.assertIn("RUN_BUDGET_MIN=75", run)
        self.assertIn("201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6", run)
        self.assertIn("72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c", run)
        main_tf = open(os.path.join(kit, "main.tf")).read()
        self.assertIn("count = var.enable_apply ? 1 : 0", main_tf)
        self.assertNotIn("floatingip", main_tf)


if __name__ == "__main__":
    unittest.main()
