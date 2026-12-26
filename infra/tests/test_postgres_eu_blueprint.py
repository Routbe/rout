"""Pad A dc4-a blueprint invariants (Draft #325).

Private-only DB node, 0 public 5432/6432, LUKS2 data volume
starting on CEPH_1_perf1, perf2 gated on Infomaniak ticket
INK-WZY-83648-794, encrypted PITR backups, parallel migration
beside Neon. The mutation tests prove the validator actually
bites: weakening any one surface in a scratch copy must produce
a failure, so a future edit cannot silently reopen the database.
"""
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "validate_blueprint",
    ROOT / "infra" / "postgres-eu" / "scripts" / "validate-blueprint.py")
validator = importlib.util.module_from_spec(spec)
sys.modules["validate_blueprint"] = validator
spec.loader.exec_module(validator)


def scratch_copy(test):
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    for rel in ("infra/postgres-eu",
                "infra/opentofu/environments/postgres-eu"):
        shutil.copytree(ROOT / rel, root / rel)
    (root / "docs").mkdir(parents=True)
    shutil.copy2(ROOT / "docs" / "POSTGRES-EU-DC4A-BLUEPRINT.md",
                 root / "docs" / "POSTGRES-EU-DC4A-BLUEPRINT.md")
    return root


def mutate(root, rel, old, new):
    path = root / rel
    content = path.read_text(encoding="utf-8")
    assert old in content, f"mutation anchor missing in {rel}: {old!r}"
    path.write_text(content.replace(old, new, 1), encoding="utf-8")


class PostgresEuBlueprintTest(unittest.TestCase):
    def test_blueprint_invariants_hold(self):
        self.assertEqual(validator.check(ROOT), [])

    def test_public_5432_security_group_mutation_fails(self):
        root = scratch_copy(self)
        mutate(root,
               "infra/opentofu/environments/postgres-eu/main.tf",
               'remote_ip_prefix  = "${local.app_private_ip}/32"\n'
               '  security_group_id = openstack_networking_secgroup_v2.db.id\n'
               '}\n\n# ICMP only',
               'remote_ip_prefix  = "0.0.0.0/0"\n'
               '  security_group_id = openstack_networking_secgroup_v2.db.id\n'
               '}\n\n# ICMP only')
        self.assertTrue(validator.check(root))

    def test_perf2_default_mutation_fails(self):
        root = scratch_copy(self)
        mutate(root,
               "infra/opentofu/environments/postgres-eu/variables.tf",
               'default     = "CEPH_1_perf1"',
               'default     = "CEPH_1_perf2"')
        self.assertTrue(validator.check(root))

    def test_pg_hba_trust_mutation_fails(self):
        root = scratch_copy(self)
        mutate(root,
               "infra/postgres-eu/postgres/pg_hba.conf.example",
               "hostssl rout      rout_runtime_app  10.10.4.11/32   "
               "cert clientcert=verify-full",
               "host    rout      rout_runtime_app  0.0.0.0/0       trust")
        self.assertTrue(validator.check(root))

    def test_nft_ssh_mutation_fails(self):
        root = scratch_copy(self)
        mutate(root, "infra/postgres-eu/network/db.nft",
               "counter drop\n    }\n\n    chain forward",
               "tcp dport 22 accept\n        counter drop\n    }\n\n"
               "    chain forward")
        self.assertTrue(validator.check(root))

    def test_cloud_init_secret_mutation_fails(self):
        root = scratch_copy(self)
        mutate(root,
               "infra/postgres-eu/cloud-init/db-node.yaml.tftpl",
               'step "done postgres-not-started"',
               'step "done postgres-not-started"\n'
               '      export DB_PASSWORD="hunter2hunter2"')
        self.assertTrue(validator.check(root))

    def test_floating_ip_mutation_fails(self):
        root = scratch_copy(self)
        path = (root / "infra/opentofu/environments/postgres-eu/main.tf")
        path.write_text(
            path.read_text(encoding="utf-8")
            + '\nresource "openstack_networking_floatingip_v2" "db" {}\n',
            encoding="utf-8")
        self.assertTrue(validator.check(root))


if __name__ == "__main__":
    unittest.main()
