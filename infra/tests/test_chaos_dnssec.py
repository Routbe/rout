"""DNSSEC chaos scenarios run under the infra unit tests too, so a
regression in the validation model fails the Infra workflow even when
the Chaos workflow paths did not trigger."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "chaos"))

from dnssec_fault import run_chaos  # noqa: E402


class DnssecFaultTest(unittest.TestCase):
    def test_all_faults_are_bogus_and_intact_chain_is_secure(self) -> None:
        lines = run_chaos()
        self.assertEqual(len(lines), 7)
        self.assertIn("intact_chain verdict=secure", lines[0])
        for line in lines[1:]:
            self.assertIn("verdict=bogus", line)


if __name__ == "__main__":
    unittest.main()
