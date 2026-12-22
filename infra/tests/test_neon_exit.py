"""Exit C guards: Merkle verifier, drain/abort state machine,
auth templates (15-minute OpenBao PKI + dynamic DB credentials, no
static login/password), harness honesty (real 0337 replay, real
OpenBao, nothing synthetic or simulated), and doc consistency.
The container proof is .github/workflows/neon-exit.yml; these
tests pin the pure logic and templates so a regression fails
before CI containers start.
"""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXIT_DIR = ROOT / "infra" / "neon-exit"
sys.path.insert(0, str(EXIT_DIR))


def load(name):
    spec = importlib.util.spec_from_file_location(name, EXIT_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


merkle = load("merkle_checksum")
engine_mod = load("neon_exit")

H = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731
TABLES = [engine_mod.TableSpec("public", "users", ("id",)),
          engine_mod.TableSpec("public", "audit", ("id",))]


def rows(*specs):
    return [merkle.RowLeaf("public", t, pk, H(f"{t}-{pk}-{v}"))
            for t, pk, v in specs]


class MerkleTest(unittest.TestCase):
    def snap(self, r):
        return merkle.build_snapshot(r, [("public", "users"),
                                         ("public", "audit")])

    def test_zero_drift_identical(self):
        r = rows(("users", "1", "a"), ("users", "2", "b"),
                 ("audit", "1", "x"))
        drift = merkle.verify_zero_drift(self.snap(r), self.snap(list(r)))
        self.assertEqual(drift.total, 0)

    def test_changed_row_localised(self):
        a = self.snap(rows(("users", "1", "a"), ("users", "2", "b")))
        b = self.snap(rows(("users", "1", "a"), ("users", "2", "CHANGED")))
        with self.assertRaises(ValueError) as ctx:
            merkle.verify_zero_drift(a, b)
        self.assertIn("public.users.2", str(ctx.exception))

    def test_missing_and_extra_rows(self):
        a = self.snap(rows(("users", "1", "a")))
        b = self.snap(rows(("users", "2", "b")))
        drift = merkle.diff_snapshots(a, b)
        self.assertEqual(drift.missing_on_target,
                         [("public", "users", "1")])
        self.assertEqual(drift.extra_on_target, [("public", "users", "2")])
        self.assertGreater(drift.total, 0)

    def test_empty_table_has_named_root_and_counts(self):
        empty = self.snap(rows(("users", "1", "a")))
        filled = self.snap(rows(("users", "1", "a"), ("audit", "1", "x")))
        self.assertNotEqual(empty.global_root, filled.global_root)
        self.assertEqual(empty.tables[("public", "audit")].rows, 0)

    def test_duplicate_pk_refused(self):
        with self.assertRaises(ValueError):
            self.snap(rows(("users", "1", "a"), ("users", "1", "a")))

    def test_unlisted_table_refused(self):
        with self.assertRaises(ValueError):
            self.snap(rows(("secret", "1", "a")))

    def test_pkless_multiset_duplicates_count(self):
        spec = [("public", "pkless")]
        pkless = frozenset(spec)
        two = [merkle.RowLeaf("public", "pkless", H("r"), H("r"))] * 2
        one = two[:1]
        a = merkle.build_snapshot(two, spec, pkless)
        b = merkle.build_snapshot(one, spec, pkless)
        with self.assertRaises(ValueError):
            merkle.verify_zero_drift(a, b)
        merkle.verify_zero_drift(a, merkle.build_snapshot(
            list(two), spec, pkless))

    def test_odd_leaf_promoted_not_duplicated(self):
        # Duplicating the last leaf (Bitcoin style) would make
        # [a,b,c] and [a,b,c,c] collide; promotion must not.
        leaves = [hashlib.sha256(bytes([i])).digest() for i in range(3)]
        self.assertNotEqual(merkle.merkle_root(leaves),
                            merkle.merkle_root(leaves + [leaves[-1]]))

    def test_row_hash_sql_pins_and_hashes_in_db(self):
        sql = merkle.row_hash_sql("public", "users", ["id"])
        self.assertIn("sha256(convert_to(t::text, 'UTF8'))", sql)
        self.assertIn("timezone = 'UTC'", merkle.SESSION_PINS)


class EngineTest(unittest.TestCase):
    def make_engine(self, **kw):
        return engine_mod.Engine(tables=list(TABLES), **kw)

    def test_preflight_refuses_non_logical(self):
        with self.assertRaises(engine_mod.ExitAbort):
            self.make_engine().preflight(
                {"wal_level": "replica", "large_objects": 0,
                 "unlogged_tables": [], "tables_without_pk": []})

    def test_preflight_refuses_large_objects_and_unlogged(self):
        for facts in ({"large_objects": 1, "unlogged_tables": []},
                      {"large_objects": 0,
                       "unlogged_tables": ["public.x"]}):
            with self.assertRaises(engine_mod.ExitAbort):
                self.make_engine().preflight(
                    {"wal_level": "logical", "tables_without_pk": [],
                     **facts})

    def test_pkless_table_needs_full_identity_and_allowlist(self):
        bad = engine_mod.TableSpec("public", "pkless", ())
        with self.assertRaises(engine_mod.ExitAbort):
            bad.validate()
        ok = engine_mod.TableSpec("public", "pkless", (),
                                  replica_identity_full=True,
                                  allow_pkless=True)
        ok.validate()

    def test_publication_names_tables_never_all_tables(self):
        sql = engine_mod.publication_sql(TABLES)
        self.assertIn('"public"."users"', sql)
        self.assertNotIn("FOR ALL TABLES", sql)

    def test_subscription_sql_has_no_secret_literal(self):
        sql = engine_mod.subscription_sql()
        self.assertIn("${NEON_EXIT_PUBLISHER_CONNINFO}", sql)
        self.assertIn("password_required = true", sql)
        self.assertIn("disable_on_error = true", sql)

    def test_conninfo_redaction(self):
        redacted = engine_mod.redact_conninfo(
            "host=x password=hunter2 sslpassword='a b' "
            "postgresql://user:secret@host/db")
        self.assertNotIn("hunter2", redacted)
        self.assertNotIn("secret", redacted)

    def test_lag_gate_needs_three_samples_under_1s(self):
        eng = self.make_engine()
        with self.assertRaises(engine_mod.ExitAbort):
            eng.assert_lag_gate([0.1, 0.2])
        with self.assertRaises(engine_mod.ExitAbort):
            eng.assert_lag_gate([0.1, 1.0, 0.2])
        eng.assert_lag_gate([0.9, 0.1, 0.0])

    def test_drain_success_inside_budget(self):
        now = [100.0]
        eng = self.make_engine(clock=lambda: now[0],
                               sleep=lambda s: now.__setitem__(0, now[0] + s))
        eng.state = engine_mod.State.REPLICATING
        states = iter([("0/100", 9.0), ("0/200", 0.0)])
        elapsed = eng.drain(lambda: "0/200", lambda: next(states))
        self.assertLess(elapsed, engine_mod.DRAIN_BUDGET_SECONDS)
        self.assertEqual(eng.state, engine_mod.State.DRAINING)

    def test_drain_overshoot_lsn_counts_as_drained(self):
        eng = self.make_engine()
        eng.state = engine_mod.State.REPLICATING
        eng.drain(lambda: "0/200", lambda: ("0/2A0", 0.0))

    def test_drain_budget_exceeded_aborts(self):
        now = [0.0]
        eng = self.make_engine(clock=lambda: now[0],
                               sleep=lambda s: now.__setitem__(0, now[0] + 1))
        eng.state = engine_mod.State.REPLICATING
        with self.assertRaises(engine_mod.ExitAbort):
            eng.drain(lambda: "0/200", lambda: ("0/100", 9.0), budget=2.0)

    def test_unparseable_lsn_never_drained(self):
        self.assertFalse(engine_mod._lsn_at_least("garbage", "0/1"))
        self.assertTrue(engine_mod._lsn_at_least("1/0", "0/FFFFFFFF"))

    def test_verify_drift_aborts(self):
        eng = self.make_engine()
        eng.state = engine_mod.State.DRAINING
        with self.assertRaises(engine_mod.ExitAbort):
            eng.verify(rows(("users", "1", "a")),
                       rows(("users", "1", "b")))

    def test_sequence_assertion(self):
        eng = self.make_engine()
        eng.assert_sequences([("s1", "ok")])
        with self.assertRaises(engine_mod.ExitAbort):
            eng.assert_sequences([("s1", "FAIL")])

    def test_abort_rollback_ordered_and_idempotent(self):
        executed = []
        eng = self.make_engine(
            execute=lambda side, sql: executed.append((side, sql)) or [])
        eng.state = engine_mod.State.DRAINING
        verdict = eng.abort("test")
        self.assertEqual(verdict["state"], "aborted")
        sqls = [sql for _, sql in executed]
        self.assertIn("DROP SUBSCRIPTION IF EXISTS", sqls[0])
        self.assertIn("DROP PUBLICATION IF EXISTS", sqls[-1])
        eng.abort("again")  # idempotent re-run converges

    def test_ready_cannot_r1_abort(self):
        eng = self.make_engine()
        eng.state = engine_mod.State.READY
        with self.assertRaises(engine_mod.ExitAbort):
            eng.abort("too late")

    def test_illegal_transition_refused(self):
        eng = self.make_engine()
        with self.assertRaises(engine_mod.ExitAbort):
            eng.ready()

    def test_plan_is_dry_run(self):
        plan = engine_mod.plan(list(TABLES))
        self.assertIn("plan-only", plan["mode"])
        self.assertEqual(plan["gates"]["drain_budget_seconds"], 5.0)


class AuthTemplateTest(unittest.TestCase):
    def test_pki_role_15_minutes_client_only(self):
        role = json.loads((EXIT_DIR / "openbao-pki-db-role.json").read_text())
        self.assertEqual(role["ttl"], "900s")
        self.assertEqual(role["max_ttl"], "900s")
        self.assertTrue(role["client_flag"])
        self.assertFalse(role["server_flag"])
        # CN = dynamic username (routdb-<role>-<random>).
        self.assertIn("routdb-*", role["allowed_domains"])
        self.assertTrue(role["allow_glob_domains"])

    def test_database_dynamic_roles_15_minutes(self):
        cfg = json.loads(
            (EXIT_DIR / "openbao-database-dynamic-roles.json").read_text())
        self.assertEqual(cfg["default_ttl_seconds"], 900)
        self.assertEqual(cfg["max_ttl_seconds"], 900)
        self.assertIn("routdb-", cfg["username_template"])
        names = {r["name"] for r in cfg["roles"]}
        self.assertEqual(names, {"rout-runtime-app", "rout-runtime-auth",
                                 "rout-runtime-system", "rout-replicator"})
        for role in cfg["roles"]:
            self.assertEqual(role["default_ttl"], "900s")
            self.assertEqual(role["max_ttl"], "900s")
            create = " ".join(role["creation_statements"])
            self.assertIn("VALID UNTIL '{{expiration}}'", create)
            self.assertIn("DROP ROLE", " ".join(role["revocation_statements"]))
        runtime = next(r for r in cfg["roles"]
                       if r["name"] == "rout-runtime-app")
        self.assertIn("NOINHERIT", runtime["creation_statements"][0])
        self.assertIn("IN ROLE rout_app", runtime["creation_statements"][0])
        replicator = next(r for r in cfg["roles"]
                          if r["name"] == "rout-replicator")
        self.assertIn("REPLICATION BYPASSRLS",
                      replicator["creation_statements"][0])
        # No static-role file may come back.
        self.assertFalse(
            (EXIT_DIR / "openbao-database-static-roles.json").exists())

    def test_hba_mtls_scram_no_plaintext_no_trust(self):
        hba = (EXIT_DIR / "pg_hba.conf.template").read_text()
        self.assertIn("scram-sha-256 clientcert=verify-full", hba)
        self.assertIn("reject", hba)
        for line in hba.splitlines():
            if line.strip() and not line.strip().startswith("#"):
                self.assertNotIn("trust", line)
                self.assertNotIn("md5", line)

    def test_lease_policy_scoped(self):
        policy = (ROOT / "deploy/openbao/policies/rout-db-lease.hcl").read_text()
        self.assertIn("pki_int/issue/rout-db-client", policy)
        self.assertIn("database/creds/rout-runtime-app", policy)
        self.assertIn("database/creds/rout-replicator", policy)
        self.assertIn("sys/leases/revoke", policy)
        self.assertNotIn("static-creds", policy)
        self.assertIn('path "transit/*"', policy)

    def test_ceremony_policy_rewraps_user_keys_without_decrypt(self):
        policy = (ROOT / "deploy/openbao/policies/rout-kek-rewrap.hcl").read_text()
        self.assertIn('path "transit/rewrap/rout-user-*"', policy)
        self.assertIn('path "transit/decrypt/*"', policy)

    def test_no_password_literals_in_engine(self):
        for name in ("neon_exit.py", "merkle_checksum.py", "ci_harness.py"):
            source = (EXIT_DIR / name).read_text()
            self.assertNotIn("ci-runtime-password", source)
            self.assertNotIn("ci-replicator-password", source)


class HarnessHonestyTest(unittest.TestCase):
    """The CI proof must stay real: 0337 replay on both sides,
    a real OpenBao container, dynamic creds, production ZK code.
    A synthetic schema or a simulated rotation must fail here."""

    @classmethod
    def setUpClass(cls):
        cls.harness = (EXIT_DIR / "ci_harness.py").read_text()
        cls.workflow = (ROOT / ".github/workflows/neon-exit.yml").read_text()

    def test_no_synthetic_schema_or_simulation(self):
        for needle in ("exit_users", "exit_notes", "exit_zk",
                       "simulated", "SCHEMA_SQL", "ci-certs"):
            self.assertNotIn(needle, self.harness, needle)
            self.assertNotIn(needle, self.workflow, needle)
        self.assertFalse((EXIT_DIR / "ci-certs.sh").exists())

    def test_real_openbao_and_replay_wired(self):
        for needle in ("openbao/openbao:2.7.3@sha256:",
                       "sys/init", "sys/unseal",
                       "database/creds/", "pki_int/issue/",
                       "transit/keys/rout-blind-index",
                       "replay_migrations.ts", "zk_e2e.ts",
                       "schema.snapshot.json", "603"):
            self.assertIn(needle, self.harness, needle)
        self.assertIn("ci_harness.py", self.workflow)

    def test_zk_e2e_uses_production_code(self):
        zk = (EXIT_DIR / "zk_e2e.ts").read_text()
        self.assertIn("src/lib/zkdb/service.server", zk)
        self.assertIn("src/lib/zkdb/transit.server", zk)
        self.assertIn("rout_zk_key_register", zk)
        replay = (EXIT_DIR / "replay_migrations.ts").read_text()
        self.assertIn("migration-plan", replay)
        self.assertIn("migrationDefinerGuardSql", replay)
        self.assertIn("0337_", replay)


class DocsConsistencyTest(unittest.TestCase):
    def test_engine_doc_states_hard_numbers(self):
        doc = (ROOT / "docs/security/NEON-EXIT-ENGINE.md").read_text()
        for needle in ("0 drift", "5 seconden", "15 minuten",
                       "SCRAM-SHA-256-PLUS", "verify-full",
                       "0337", "603", "R1", "akkoord",
                       "dynamische", "OpenBao"):
            self.assertIn(needle, doc, needle)

    def test_zk_activation_doc(self):
        doc = (ROOT / "docs/security/ZK-ACTIVATION-REWRAP.md").read_text()
        for needle in ("0333", "openbao-transit", "rewrap",
                       "crypto-shred", "akkoord"):
            self.assertIn(needle, doc, needle)

    def test_decommission_doc(self):
        doc = (ROOT / "docs/security/NEON-DECOMMISSION.md").read_text()
        for needle in ("crypto-wipe", "T+7d", "akkoord",
                       "min_decryption_version"):
            self.assertIn(needle, doc, needle)


if __name__ == "__main__":
    unittest.main()
