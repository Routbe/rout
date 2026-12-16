import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from wipe_gate import evaluate

GOOD = {"rows_remaining": 0, "objects_remaining": 0, "snapshots_remaining": 0,
        "wal_segments_remaining": 0, "api_keys_active": 0,
        "branches_remaining": 0, "crypto_shred_readback": 404,
        "backup_restore_verified": True, "explicit_akkoord": True}

class WipeGate(unittest.TestCase):
    def test_go(self):
        self.assertEqual(evaluate(GOOD), [])
    def test_each_blocker_refuses(self):
        for k in GOOD:
            bad = dict(GOOD); bad[k] = 1 if isinstance(GOOD[k], int) else False
            self.assertTrue(evaluate(bad), k)
    def test_empty_refuses(self):
        self.assertGreaterEqual(len(evaluate({})), 8)
    def test_harness_pins(self):
        src = (pathlib.Path(__file__).parent / "harness.py").read_text()
        self.assertIn("@sha256:b9418c63", src)  # openbao amd64 pin (#127)
        self.assertIn("@sha256:2ccc3d98", src)  # postgres pin (pins.json)
        self.assertIn("tls_require_and_verify_client_cert = true", src)
        self.assertNotIn("tls_disable", src)
        self.assertIn('"secret_shares": 5, "secret_threshold": 3', src)

if __name__ == "__main__":
    unittest.main()
