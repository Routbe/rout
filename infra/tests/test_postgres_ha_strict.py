"""Gate G9 strict PostgreSQL HA invariants (resolved 2026-12-14).

Strict synchronous replication with remote_apply, 3-voter etcd
quorum and watchdog-required fencing must hold identically in the
Patroni contract, the OpenTofu validations and the CI probes.
The mutation tests prove the policy gate actually bites: weakening
any one surface in a scratch copy must produce a failure, so a
future edit cannot silently reintroduce async degradation.
"""
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "policy_check", ROOT / "scripts" / "policy-check.py")
policy = importlib.util.module_from_spec(spec)
sys.modules["policy_check"] = policy
spec.loader.exec_module(policy)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class StrictSyncContractTest(unittest.TestCase):
    def test_patroni_strict_remote_apply_fencing(self):
        patroni = read("postgres-ha/patroni/patroni.yml.example")
        for needle in [
            "synchronous_mode: true",
            "synchronous_mode_strict: true",
            "synchronous_node_count: 1",
            'synchronous_commit: "remote_apply"',
            "failsafe_mode: false",
            "mode: required",
            "device: /dev/watchdog",
            "max_standby_streaming_delay: 0",
        ]:
            self.assertIn(needle, patroni)
        for weaker in [
            "synchronous_mode_strict: false",
            "synchronous_mode: false",
            'synchronous_commit: "on"',
            "failsafe_mode: true",
        ]:
            self.assertNotIn(weaker, patroni)

    def test_login_roles_default_remote_apply(self):
        roles = read("postgres-ha/postgres/roles.sql")
        self.assertGreaterEqual(
            roles.count("SET synchronous_commit = 'remote_apply'"), 6)

    def test_etcd_quorum_three_voters(self):
        etcd = read("postgres-ha/etcd/etcd.yml.example")
        for voter in ["rout-data-1", "rout-data-2", "rout-witness-1"]:
            self.assertIn(voter, etcd)

    def test_opentofu_accepts_only_strict_values(self):
        variables = read("opentofu/environments/staging/variables.tf")
        for needle in [
            "var.pg_synchronous_mode_strict == true",
            'var.pg_synchronous_commit == "remote_apply"',
            'var.pg_fencing_mode == "watchdog-required"',
            "var.pg_etcd_voter_count == 3",
        ]:
            self.assertIn(needle, variables)
        tests = read("opentofu/environments/staging/tests/staging.tftest.hcl")
        for run in [
            "pg_strict_sync_policy",
            "pg_non_strict_rejected",
            "pg_weak_synchronous_commit_rejected",
            "pg_fencing_off_rejected",
            "pg_two_etcd_voters_rejected",
        ]:
            self.assertIn(run, tests)

    def test_ci_probes_strict_mechanism(self):
        ci = read("postgres-ha/ci/run-ha-pitr.sh")
        for needle in [
            "synchronous_commit=remote_apply",
            "strict_blocked_without_sync_standby",
            "strict_recovers_with_sync_standby",
            "promoted_primary_blocks_without_peer",
            "promoted_replica_has_all_acked_rows",
        ]:
            self.assertIn(needle, ci)

    def test_policy_gate_passes_on_real_tree(self):
        self.assertEqual(policy.check(ROOT), [])

    def test_policy_gate_bites_on_weakening(self):
        mutations = [
            ("postgres-ha/patroni/patroni.yml.example",
             "synchronous_mode_strict: true",
             "synchronous_mode_strict: false"),
            ("postgres-ha/patroni/patroni.yml.example",
             'synchronous_commit: "remote_apply"',
             'synchronous_commit: "on"'),
            ("postgres-ha/patroni/patroni.yml.example",
             "failsafe_mode: false", "failsafe_mode: true"),
            ("postgres-ha/patroni/patroni.yml.example",
             "mode: required", "mode: off"),
            ("opentofu/environments/staging/variables.tf",
             "var.pg_etcd_voter_count == 3",
             "var.pg_etcd_voter_count >= 2"),
        ]
        for rel, before, after in mutations:
            with self.subTest(mutation=f"{rel}: {before} -> {after}"):
                with tempfile.TemporaryDirectory() as tmp:
                    scratch = Path(tmp) / "infra"
                    shutil.copytree(ROOT, scratch, ignore=shutil.ignore_patterns('.terraform', '__pycache__'))
                    target = scratch / rel
                    text = target.read_text(encoding="utf-8")
                    self.assertIn(before, text)
                    target.write_text(text.replace(before, after, 1),
                                      encoding="utf-8")
                    self.assertNotEqual(policy.check(scratch), [])


if __name__ == "__main__":
    unittest.main()
