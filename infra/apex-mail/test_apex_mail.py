import json, os, pathlib, subprocess, sys, tempfile, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import apex_mail as m

class AntiLoop(unittest.TestCase):
    def test_cycle_refused_at_creation(self):
        with self.assertRaises(m.LoopRefused):
            m.alias_graph_check({"a@rout.be": ["b@rout.be"],
                                 "b@rout.be": ["a@rout.be"]}, {"rout.be"})
    def test_self_refused(self):
        with self.assertRaises(m.LoopRefused):
            m.alias_graph_check({"a@rout.be": ["a@rout.be"]}, {"rout.be"})
    def test_acyclic_ok(self):
        self.assertTrue(m.alias_graph_check(
            {"a@rout.be": ["b@rout.be"], "b@rout.be": ["x@example.org"]},
            {"rout.be"}))
    def test_echo_loop_stops_at_cap_by_counting(self):
        self.assertEqual(m.simulate_echo_loop(cap=10), 10)
    def test_null_reverse_path_and_caps(self):
        with self.assertRaises(m.LoopRefused):
            m.forward_decision(reverse_path="<>", headers={},
                               alias="a@rout.be", dests=["b@rout.be"])
        with self.assertRaises(m.LoopRefused):
            m.forward_decision(reverse_path="a@x.org", headers={},
                               alias="a@rout.be", dests=["b@rout.be"] * 11)
    def test_dedup_window(self):
        d = m.Dedup(3600); d.check("a@rout.be", "<1@x>", now=1000)
        with self.assertRaises(m.LoopRefused):
            d.check("a@rout.be", "<1@x>", now=2000)
        d.check("a@rout.be", "<1@x>", now=1000 + 3601)
    def test_autoreply_suppression(self):
        self.assertFalse(m.autoreply_allowed({"Auto-Submitted": "auto-replied"}, "bulk"))
        self.assertFalse(m.autoreply_allowed({"List-Id": "x"}, "bulk"))
        self.assertFalse(m.autoreply_allowed({}, "auth"))
        self.assertTrue(m.autoreply_allowed({}, "bulk"))

class SrsArc(unittest.TestCase):
    def test_srs_roundtrip_and_tamper(self):
        s = m.srs_rewrite("user@example.org", "rout.be", b"secret", ts=86400 * 100)
        self.assertEqual(m.srs_verify(s, b"secret", now=86400 * 101),
                         "user@example.org")
        self.assertIsNone(m.srs_verify(s.replace("user", "evil"), b"secret",
                                       now=86400 * 101))
        self.assertIsNone(m.srs_verify(s, b"secret", now=86400 * 200))
    def test_arc_chain(self):
        self.assertTrue(m.arc_chain_valid(
            [{"i": 1, "cv": "none"}, {"i": 2, "cv": "pass"}]))
        self.assertFalse(m.arc_chain_valid(
            [{"i": 1, "cv": "fail"}, {"i": 2, "cv": "pass"}]))
        self.assertFalse(m.arc_chain_valid([{"i": 2, "cv": "none"}]))

class Gates(unittest.TestCase):
    def test_transport_fail_closed_no_fallback(self):
        self.assertTrue(m.transport_decision("direct").startswith("HOLD"))
        self.assertTrue(m.transport_decision(
            "direct", port25_proof=True, ptr_proof=True).startswith("GO"))
        self.assertTrue(m.transport_decision("wireguard-relay").startswith("HOLD"))
        self.assertTrue(m.transport_decision(
            "wireguard-relay", relay_proof=True).startswith("GO"))
        self.assertTrue(m.transport_decision("brevo").startswith("REFUSED"))
    def test_fcrdns(self):
        self.assertTrue(m.fcrdns_ok("203.0.113.7", "mx1.rout.be",
                                    ["203.0.113.7"]))
        self.assertFalse(m.fcrdns_ok("203.0.113.7", "mx1.rout.be",
                                     ["203.0.113.8"]))
    def test_dkim_rotation(self):
        plan = [{"selector": "default-ed25519", "alg": "ed25519",
                 "publish_day": 0, "retire_day": 30, "ttl_s": 3600},
                {"selector": "next-ed25519", "alg": "ed25519",
                 "publish_day": 29, "retire_day": None, "ttl_s": 3600},
                {"selector": "default-rsa", "alg": "rsa",
                 "publish_day": 0, "retire_day": 30, "ttl_s": 3600},
                {"selector": "next-rsa", "alg": "rsa",
                 "publish_day": 29, "retire_day": None, "ttl_s": 3600}]
        self.assertTrue(m.dkim_rotation_ok(plan)[0])
        plan[1]["publish_day"] = 31
        self.assertFalse(m.dkim_rotation_ok(plan)[0])
    def test_warmup_and_decommission(self):
        self.assertIn("cap=50", m.warmup_decision(1, 0, 0))
        self.assertTrue(m.warmup_decision(3, 0.03, 0).startswith("PAUSE"))
        self.assertTrue(m.warmup_decision(1, 0, 0, "auth").startswith("REFUSED"))
        self.assertTrue(m.decommission_ok(
            m.DECOMMISSION_STEPS[:3], soak_clean=False,
            explicit_akkoord=False)[0])
        self.assertFalse(m.decommission_ok(
            m.DECOMMISSION_STEPS, soak_clean=True,
            explicit_akkoord=False)[0])

class DnsAuthAtRest(unittest.TestCase):
    def test_desired_state_dns_auth(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        desired = json.loads((root / "infra/mail/dns-desired.json").read_text())
        self.assertEqual(m.validate_dns_auth(desired), [])
    def test_tlsa_from_real_cert(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-keyout", f"{td}/k.pem", "-out",
                            f"{td}/c.pem", "-days", "1", "-subj",
                            "/CN=mx1.rout.be"], capture_output=True, check=True)
            tlsa = m.tlsa_311(f"{td}/c.pem")
            self.assertRegex(tlsa, r"^3 1 1 [0-9a-f]{64}$")
    def test_at_rest_unreadable_without_dek(self):
        dek = os.urandom(32)
        blob = m.seal_at_rest(b"queued mail body secret", dek)
        self.assertNotIn(b"secret", blob)
        self.assertEqual(m.open_at_rest(blob, dek), b"queued mail body secret")
        self.assertIsNone(m.open_at_rest(blob, os.urandom(32)))
        bad = bytearray(blob); bad[-1] ^= 1
        self.assertIsNone(m.open_at_rest(bytes(bad), dek))

if __name__ == "__main__":
    unittest.main()
