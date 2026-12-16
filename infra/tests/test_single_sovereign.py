"""single_sovereign wiring: 1-node topology, 4 vs 8 GB, honest gates.

The mock-provider tofu tests in the environment prove plan shape and
cost arithmetic; these unit tests pin the wiring around them so the
environment cannot silently drop out of the pre-apply gate, grow a
second node, or lose its apply gates. No cloud contact.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / "opentofu/environments/single-sovereign"


class SingleSovereignTest(unittest.TestCase):
    def test_environment_files_exist(self):
        for name in (
            "main.tf",
            "variables.tf",
            "outputs.tf",
            "providers.tf",
            "versions.tf",
            "terraform.tfvars.example",
            "backend.hcl.example",
            "tests/single_sovereign.tftest.hcl",
        ):
            self.assertTrue((ENV / name).is_file(), name)

    def test_exactly_one_instance_and_checks(self):
        main = (ENV / "main.tf").read_text()
        self.assertEqual(main.count('resource "openstack_compute_instance_v2"'), 1)
        self.assertIn('check "single_node_topology"', main)
        self.assertIn('check "max_ram_per_node_8gb"', main)
        self.assertIn("a2-ram4-disk50-perf1", main)
        self.assertIn("a4-ram8-disk50-perf1", main)

    def test_ram_is_explicit_4_or_8_without_default(self):
        variables = (ENV / "variables.tf").read_text()
        block = variables.split('variable "ram_gb"')[1].split("variable ")[0]
        self.assertIn("contains([4, 8], var.ram_gb)", block)
        self.assertNotIn("\n  default", block)

    def test_apply_gates_are_required_variables(self):
        variables = (ENV / "variables.tf").read_text()
        for var in (
            "q7_evidence_ref",
            "host_isolation_proof_ref",
            "hw_attestation_mode",
            "object_storage_cidrs",
            "ipv6_mode",
            "mail_port25_enabled",
        ):
            self.assertIn(f'variable "{var}"', variables, var)
        # Option B direct ext-net1: topology-only variables are gone,
        # not defaulted back into existence.
        for var in (
            "edge_ipv6_cidr",
            "ipv6_ra_mode",
            "ipv6_address_mode",
            "floating_ipv4_pool",
            "floating_ipv6_pool",
            "private_mtu",
            "floating_mtu",
        ):
            self.assertNotIn(f'variable "{var}"', variables, var)

    def test_direct_ext_net1_topology(self):
        main = (ENV / "main.tf").read_text()
        self.assertIn('data "openstack_networking_network_v2" "external"', main)
        self.assertIn("uuid = data.openstack_networking_network_v2.external.id", main)
        for resource in (
            "openstack_networking_network_v2",
            "openstack_networking_subnet_v2",
            "openstack_networking_router_v2",
            "openstack_networking_router_interface_v2",
            "openstack_networking_floatingip_v2",
            "openstack_networking_floatingip_associate_v2",
        ):
            self.assertNotIn(f'resource "{resource}"', main, resource)

    def test_mock_tests_cover_both_sizes_and_refusals(self):
        tests = (ENV / "tests/single_sovereign.tftest.hcl").read_text()
        for run in (
            "single_sovereign_4gb_topology_and_cost",
            "single_sovereign_8gb_topology_and_cost",
            "ram_above_8gb_rejected",
            "unattested_rejected",
            "empty_diode_rejected",
        ):
            self.assertIn(run, tests, run)
        self.assertIn("13.79", tests)
        self.assertIn("20.67", tests)

    def test_pre_apply_gate_and_exit_f_pointer(self):
        gate = (ROOT / "scripts/pre-apply-gate.sh").read_text()
        self.assertIn("staging exit-f single-sovereign", gate)
        exit_main = (ROOT / "opentofu/environments/exit-f/main.tf").read_text()
        self.assertIn("environments/single-sovereign", exit_main)
        readme = (ROOT / "exit-f/README.md").read_text()
        self.assertIn("€20,67/maand", readme)
        self.assertIn("single-sovereign", readme)


if __name__ == "__main__":
    unittest.main()
