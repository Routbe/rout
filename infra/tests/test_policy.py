import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("policy_check", ROOT / "scripts" / "policy-check.py")
policy = importlib.util.module_from_spec(spec)
sys.modules["policy_check"] = policy
spec.loader.exec_module(policy)


class PolicyTest(unittest.TestCase):
    def test_infra_invariants_hold(self):
        self.assertEqual(policy.check(ROOT), [])


if __name__ == "__main__":
    unittest.main()
