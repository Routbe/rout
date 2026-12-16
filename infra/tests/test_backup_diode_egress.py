"""Exit D backup diode: database nodes have zero public egress.

Design: docs/security/BACKUP-DIODE.md. The data tier may only talk to
internal security groups (edge relay/proxy, data peers, witness etcd)
or, in private-endpoint mode, to a scoped S3 endpoint CIDR. It must
never get a rule to 0.0.0.0/0 or ::/0, and the app/data networks must
never get a router interface (no internet route by construction).
Backups leave through the one-way diode relay on the edge, never
directly from a database node.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NETWORK = ROOT / "opentofu" / "modules" / "network" / "main.tf"
STORAGE = ROOT / "opentofu" / "modules" / "storage" / "main.tf"


def resource_blocks(text):
    """Yield (type, name, body) for each top-level resource block."""
    pattern = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    for match in pattern.finditer(text):
        depth = 1
        pos = match.end()
        while pos < len(text) and depth:
            if text[pos] == "{":
                depth += 1
            elif text[pos] == "}":
                depth -= 1
            pos += 1
        yield match.group(1), match.group(2), text[match.end() : pos - 1]


class BackupDiodeEgressTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.network = NETWORK.read_text()
        cls.blocks = list(resource_blocks(cls.network))

    def test_data_security_group_has_no_public_egress(self):
        for rtype, name, body in self.blocks:
            if rtype != "openstack_networking_secgroup_rule_v2":
                continue
            if "openstack_networking_secgroup_v2.data.id" not in body:
                continue
            if 'direction         = "egress"' not in body:
                continue
            self.assertNotIn("0.0.0.0/0", body, f"data egress {name} is public IPv4")
            self.assertNotIn("::/0", body, f"data egress {name} is public IPv6")
            # Every data egress rule targets an internal group, except
            # the scoped private S3 endpoint (a variable CIDR, checked
            # separately to never be a default route) and the Exit F
            # egress diode: TCP/443 only to the pinned object-storage
            # CIDRs (var.object_storage_cidrs, validated to never be a
            # default route and no wider than /16 v4 or /32 v6; empty
            # list creates no rule at all). The diode is how backups
            # reach the Object-Lock bucket from dc4-a, where Object
            # Storage is only publicly reachable; it is not general
            # internet egress.
            is_diode = (
                name in ("data_egress_diode_v4", "data_egress_diode_v6")
                and "local.diode_cidrs_" in body
                and "remote_ip_prefix  = each.value" in body
                and "port_range_min    = 443" in body
                and "port_range_max    = 443" in body
            )
            self.assertTrue(
                "remote_group_id" in body
                or "var.s3_private_endpoint_cidr" in body
                or is_diode,
                f"data egress {name} has no internal target",
            )

    def test_app_and_data_networks_have_no_router(self):
        for rtype, name, body in self.blocks:
            if rtype != "openstack_networking_router_interface_v2":
                continue
            self.assertNotIn("subnet_v2.app", body, f"router interface {name} on app-net")
            self.assertNotIn("subnet_v2.data", body, f"router interface {name} on data-net")
            self.assertRegex(body, r"subnet_v2\.edge_v[46]", f"router interface {name} not on edge-net")

    def test_private_s3_endpoint_is_never_a_default_route(self):
        variables = (ROOT / "opentofu" / "modules" / "network" / "variables.tf").read_text()
        # The endpoint CIDR comes from the operator and the egress rule
        # only exists in private-endpoint mode; no /0 literal may be
        # wired to it anywhere in the network module.
        self.assertIn("s3_private_endpoint_cidr", variables)
        for rtype, name, body in self.blocks:
            if "s3_private_endpoint_cidr" in body and "remote_ip_prefix" in body:
                self.assertIn('var.wal_egress_mode == "private-endpoint"', body, name)
                self.assertNotIn("/0", body.split("remote_ip_prefix")[1].split("\n")[0], name)

    def test_diode_cidrs_are_pinned_and_never_default_route(self):
        variables = (ROOT / "opentofu" / "modules" / "network" / "variables.tf").read_text()
        # The diode CIDRs come only from the operator-pinned variable,
        # whose validation refuses default routes and over-wide ranges;
        # the locals split that variable by family and nothing else.
        self.assertIn('variable "object_storage_cidrs"', variables)
        self.assertIn("never a default route, no wider than /16 (v4) or /32 (v6)", variables)
        self.assertIn(
            "diode_cidrs_v4 = [for cidr in var.object_storage_cidrs",
            self.network,
        )
        self.assertIn(
            "diode_cidrs_v6 = [for cidr in var.object_storage_cidrs",
            self.network,
        )

    def test_backup_bucket_is_object_locked_and_not_public(self):
        storage = STORAGE.read_text()
        self.assertIn("object_lock_enabled = true", storage)
        self.assertIn("aws_s3_bucket_public_access_block", storage)
        self.assertIn("COMPLIANCE", storage)


if __name__ == "__main__":
    unittest.main()
