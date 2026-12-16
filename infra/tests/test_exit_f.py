"""Exit F proofs: egress diode refusals, ticket-key RAM-only
contract, protected-target policy, required-image gate.

Static and fixture based, no cloud contact. The kernel behaviours
(XDP attach, LSM load, root ptrace refusal) are staging gates; CI
compiles the objects and proves the policy that drives them.
"""

import base64
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


diode = load_module("render_egress_diode", "scripts/render-egress-diode.py")
ticket = load_module("ticket_key_rotation", "scripts/ticket-key-rotation.py")
policy = load_module("policy_check_exit_f", "scripts/policy-check.py")
supply = load_module("supply_chain_check_exit_f", "scripts/supply-chain-check.py")


class DiodeTest(unittest.TestCase):
    def test_empty_cidrs_refused(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render([])

    def test_default_route_refused(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render(["0.0.0.0/0"])

    def test_wide_range_refused(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render(["185.0.0.0/8"])

    def test_documentation_refused(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render(["203.0.113.0/24"])

    def test_private_refused_without_proof(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render(["10.99.0.0/24"])

    def test_ipv6_parity_required(self):
        with self.assertRaises(diode.DiodeRefused):
            diode.render(["185.0.0.0/16"], require_ipv6=True)

    def test_render_pinned_cidrs_only(self):
        ruleset = diode.render(
            ["185.0.0.0/16", "2001:1600::/32"], require_ipv6=True)
        self.assertIn("object_storage_v4", ruleset)
        self.assertIn("object_storage_v6", ruleset)
        self.assertIn("policy drop", ruleset)
        self.assertIn("tcp dport 443 accept", ruleset)
        self.assertNotIn("0.0.0.0/0", ruleset)


def key_doc(version=2, issued_at=None, current=b"c" * 80, previous=b"p" * 80):
    return {"data": {
        "data": {
            "current_b64": base64.b64encode(current).decode(),
            "previous_b64": base64.b64encode(previous).decode()
            if previous else None,
            "issued_at": time.time() if issued_at is None else issued_at,
        },
        "metadata": {"version": version},
    }}


class TicketKeyTest(unittest.TestCase):
    def test_valid_set(self):
        parsed = ticket.validate_key_set(key_doc())
        self.assertEqual(parsed["version"], 2)
        self.assertEqual(len(parsed["current"]), 80)

    def test_wrong_length_refused(self):
        with self.assertRaises(ticket.RotationRefused):
            ticket.validate_key_set(key_doc(current=b"short"))

    def test_stale_set_refused(self):
        with self.assertRaises(ticket.RotationRefused):
            ticket.validate_key_set(
                key_doc(issued_at=time.time() - ticket.MAX_AGE_SECONDS - 60))

    def test_unrotated_set_refused(self):
        with self.assertRaises(ticket.RotationRefused):
            ticket.validate_key_set(key_doc(previous=b"c" * 80))

    def test_write_refuses_non_tmpfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            mounts = f"/dev/sda1 {tmp} ext4 rw 0 0\n"
            with self.assertRaises(ticket.RotationRefused):
                ticket.write_key_set(
                    ticket.validate_key_set(key_doc()), Path(tmp), mounts)

    def test_write_tmpfs_mode_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            mounts = f"tmpfs {tmp} tmpfs rw,nosuid,nodev 0 0\n"
            ticket.write_key_set(
                ticket.validate_key_set(key_doc(version=3)), Path(tmp), mounts)
            current = Path(tmp, "ticket-key-current")
            self.assertEqual(current.read_bytes(), b"c" * 80)
            self.assertEqual(oct(current.stat().st_mode & 0o777), "0o600")
            with self.assertRaises(ticket.RotationRefused):
                ticket.write_key_set(
                    ticket.validate_key_set(key_doc(version=2)),
                    Path(tmp), mounts)


class ExitFPolicyTest(unittest.TestCase):
    def test_policy_invariants_hold(self):
        self.assertEqual(policy.check(ROOT), [])

    def test_protected_set_exact(self):
        doc = json.loads(
            (ROOT / "host/kernel-sandbox/policy.json").read_text())
        protected = {name for name, svc in doc["services"].items()
                     if svc.get("protected")}
        self.assertEqual(protected, {"openbao", "rout-app", "rout-admin"})
        self.assertFalse(doc["xdp"]["udp443_enabled_default"])

    def test_required_images_block_mirror(self):
        pins = supply.load_pins()
        names = {entry["name"] for entry in pins["required_images"]}
        self.assertEqual(
            names, {"openbao", "envoy", "stalwart", "postgres-patroni", "etcd"})
        # With registry+identity set but cosign absent or images
        # unpinned, mirror mode must fail, never pass.
        env = dict(os.environ, ROUT_MIRROR_REGISTRY="mirror.invalid",
                   ROUT_COSIGN_CERT_IDENTITY="test-identity")
        old = dict(os.environ)
        os.environ.update(env)
        try:
            failures = supply.mirror_failures(pins)
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertTrue(failures)


if __name__ == "__main__":
    unittest.main()


attestation = load_module("host_attestation_gate", "scripts/host-attestation-gate.py")


class AttestationGateTest(unittest.TestCase):
    def test_production_unattested_refused(self):
        with self.assertRaises(attestation.AttestationRefused):
            attestation.check({"HW_ATTESTATION_MODE": "none-staging-only"},
                              "production", Path("/nonexistent"), "")

    def test_staging_unattested_labelled(self):
        verdict = attestation.check(
            {"HW_ATTESTATION_MODE": "none-staging-only"},
            "staging", Path("/nonexistent"), "")
        self.assertIn("staging-only", verdict)

    def test_quote_without_verifier_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            quote = Path(tmp, "quote.bin")
            quote.write_bytes(b"quote")
            with self.assertRaises(attestation.AttestationRefused):
                attestation.check({"HW_ATTESTATION_MODE": "vtpm2-quote"},
                                  "production", quote, "")

    def test_unknown_mode_refused(self):
        with self.assertRaises(attestation.AttestationRefused):
            attestation.check({"HW_ATTESTATION_MODE": "trust-me"},
                              "staging", Path("/nonexistent"), "")


class SizingAndCoordinationTest(unittest.TestCase):
    def test_sizing_profiles_exact_and_documented(self):
        variables = (ROOT / "opentofu/environments/exit-f/variables.tf").read_text()
        self.assertIn('variable "sizing_profile"', variables)
        self.assertIn('"lean_ha"', variables)
        self.assertIn('"full_ha"', variables)
        readme = (ROOT / "exit-f/README.md").read_text()
        for needle in ("€107,56/maand", "€181,57/maand", "16 vCPU",
                       "28 vCPU", "290 GiB", "610 GiB"):
            self.assertIn(needle, readme)
        tests = (ROOT / "opentofu/environments/exit-f/tests/exit_f.tftest.hcl").read_text()
        self.assertIn("lean_ha_same_topology_smaller_sizing", tests)
        self.assertIn("unknown_sizing_profile_rejected", tests)

    def test_bpf_verifier_gate_wired(self):
        workflow = (ROOT.parent / ".github/workflows/kernel-sandbox.yml").read_text()
        self.assertIn("verify-bpf-qemu.sh", workflow)
        script = (ROOT / "host/kernel-sandbox/ebpf/verify-bpf-qemu.sh").read_text()
        self.assertIn("lsm=landlock,lockdown,yama,apparmor,bpf", script)
        self.assertIn("ROUT_BPF_VERIFY_PASS", script)
        loader = (ROOT / "host/kernel-sandbox/ebpf/verify_bpf.c").read_text()
        self.assertIn("root cannot ptrace-attach protected target", loader)
        self.assertIn("bpf_prog_test_run_opts", loader)

    def test_merge_order_covers_all_exit_prs(self):
        doc = (ROOT / "exit-f/MERGE-ORDER.md").read_text()
        for pr in ("#121", "#122", "#123", "#124", "#125", "#126"):
            self.assertIn(pr, doc)
        self.assertIn("11", doc)
        self.assertIn("policy.json", doc)
