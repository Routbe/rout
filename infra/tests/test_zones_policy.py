"""3-zone policy verifier: positive shape + negative mutations.

Every mutation weakens exactly one control in a copied tree and
must make the verifier fail. A verifier that passes a weakened
policy is theatre; these tests are the proof it does not.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "zones"))
import verify  # noqa: E402

ZONES_ROOT = Path(__file__).resolve().parents[1] / "zones"


class ZonesPolicyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "zones"
        shutil.copytree(ZONES_ROOT, self.root,
                        ignore=shutil.ignore_patterns("__pycache__"))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def failures(self):
        failures, _ = verify.check(self.root)
        return failures

    def mutate_json(self, zone, fn):
        path = self.root / zone / "zone.json"
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data, indent=2) + "\n")

    def mutate_text(self, zone, filename, old, new):
        path = self.root / zone / filename
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))

    def assert_mutation_fails(self, needle):
        failures = self.failures()
        self.assertTrue(failures, "weakened policy unexpectedly passed")
        self.assertTrue(any(needle in f for f in failures),
                        f"expected failure containing {needle!r}, got {failures}")

    def test_shipped_policy_passes_as_template(self):
        failures, templates = verify.check(self.root)
        self.assertEqual(failures, [])
        # Root hashes are build-time pins: TEMPLATE, never fake PASS.
        self.assertEqual(templates, {z: True for z in verify.ZONES})

    def test_nft_policy_accept_fails(self):
        self.mutate_text("core", "node.nft",
                         "hook input priority 0; policy drop;",
                         "hook input priority 0; policy accept;")
        self.assert_mutation_fails("policy is 'accept'")

    def test_nft_extra_ssh_accept_fails(self):
        self.mutate_text("edge", "node.nft",
                         "    tcp dport 443 accept\n",
                         "    tcp dport 443 accept\n    tcp dport 22 accept\n")
        self.assert_mutation_fails("nft inbound")

    def test_nft_wildcard_accept_fails(self):
        self.mutate_text("connector-broker", "node.nft",
                         "    ct state invalid drop\n",
                         "    ct state invalid drop\n    accept\n")
        self.assert_mutation_fails("wildcard")

    def test_core_egress_widening_fails(self):
        self.mutate_json("core", lambda d: d.update(allowed_egress_tcp=[443]))
        self.assert_mutation_fails("exceeds zone ceiling")

    def test_edge_inbound_widening_fails(self):
        self.mutate_json("edge", lambda d: d.update(allowed_inbound_tcp=[80, 443, 8443]))
        self.assert_mutation_fails("exceeds zone ceiling")

    def test_systemd_no_new_privileges_dropped_fails(self):
        self.mutate_text("core", "rout-zone.service",
                         "NoNewPrivileges=yes\n", "")
        self.assert_mutation_fails("NoNewPrivileges")

    def test_systemd_protect_system_weakened_fails(self):
        self.mutate_text("edge", "rout-zone.service",
                         "ProtectSystem=strict", "ProtectSystem=full")
        self.assert_mutation_fails("ProtectSystem")

    def test_systemd_mdwx_disabled_fails(self):
        self.mutate_text("connector-broker", "rout-zone.service",
                         "MemoryDenyWriteExecute=yes",
                         "MemoryDenyWriteExecute=no")
        self.assert_mutation_fails("MemoryDenyWriteExecute")

    def test_systemd_dangerous_capability_fails(self):
        self.mutate_text("core", "rout-zone.service",
                         "CapabilityBoundingSet=\n",
                         "CapabilityBoundingSet=CAP_SYS_ADMIN\n")
        self.assert_mutation_fails("CapabilityBoundingSet")

    def test_systemd_root_user_fails(self):
        self.mutate_text("edge", "rout-zone.service",
                         "User=rout-edge", "User=root")
        self.assert_mutation_fails("non-root")

    def test_verity_mode_ignore_fails(self):
        self.mutate_json("core", lambda d: d["verity"].update(mode="ignore"))
        self.assert_mutation_fails("verity mode")

    def test_verity_writable_overlay_fails(self):
        self.mutate_json("edge", lambda d: d["verity"].update(overlay_writable=True))
        self.assert_mutation_fails("writable overlay")

    def test_verity_zero_hash_fails(self):
        self.mutate_json("core", lambda d: d["verity"].update(
            root_hash="0" * 64, template=False))
        self.assert_mutation_fails("root_hash")

    def test_verity_token_outside_template_fails(self):
        self.mutate_json("connector-broker",
                         lambda d: d["verity"].update(template=False))
        self.assert_mutation_fails("outside template")

    def test_real_hash_pin_passes_not_template(self):
        self.mutate_json("core", lambda d: d["verity"].update(
            root_hash="a" * 64, template=False))
        failures, templates = verify.check(self.root)
        self.assertEqual(failures, [])
        self.assertFalse(templates["core"])


if __name__ == "__main__":
    unittest.main()
