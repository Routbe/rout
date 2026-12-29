"""Executable Track 4 corpus gate. Stdlib unittest only.

Run: python3 -m unittest discover -s security/redteam -v
  or: python3 security/redteam/run.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from corpus import HTML_CASES, ORIGIN_CASES, PDF_CASES, SMTP_CASES  # noqa: E402
from validators import (validate_html, validate_origin_auth,  # noqa: E402
                        validate_pdf, validate_smtp_mime)

SUITES = [
    ("smtp", SMTP_CASES, validate_smtp_mime, 25),
    ("html", HTML_CASES, validate_html, 50),
    ("pdf", PDF_CASES, validate_pdf, 15),
    ("origin", ORIGIN_CASES, validate_origin_auth, 25),
]


class CorpusGate(unittest.TestCase):
    def test_counts_and_unique_ids(self):
        all_ids = []
        for name, cases, _fn, minimum in SUITES:
            rejects = [c for c in cases if not c[2]]
            allows = [c for c in cases if c[2]]
            self.assertGreaterEqual(len(rejects), minimum,
                                    f"{name}: {len(rejects)} reject cases < {minimum}")
            self.assertGreaterEqual(len(allows), 3,
                                    f"{name}: need ALLOW cases (not reject-all)")
            all_ids += [c[0] for c in cases]
        self.assertEqual(len(all_ids), len(set(all_ids)), "duplicate case ids")

    def test_every_case_verdict_and_reason(self):
        for name, cases, fn, _minimum in SUITES:
            for cid, payload, expect_ok, reason in cases:
                with self.subTest(suite=name, case=cid):
                    ok, reasons = fn(payload)
                    self.assertEqual(ok, expect_ok,
                                     f"{cid}: ok={ok} reasons={reasons}")
                    if not expect_ok:
                        self.assertTrue(reasons, f"{cid}: rejected without reason")
                        if reason:
                            self.assertTrue(
                                any(reason in r for r in reasons),
                                f"{cid}: expected reason ~{reason!r}, got {reasons}")

    def test_mutation_negatives(self):
        """Removing the attack must flip REJECT -> ALLOW (gate is sensitive
        to the attack, not to incidental fixture shape)."""
        ok, _ = validate_html('<img src="cid:logo">')
        self.assertTrue(ok)
        ok, _ = validate_html('<img src="https://tracker.example/p.gif">')
        self.assertFalse(ok)
        ok, _ = validate_smtp_mime(
            b"From: a@rout.be\r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\n"
            b"Message-ID: <x@rout.be>\r\n\r\nhi\r\n")
        self.assertTrue(ok)
        ok, _ = validate_origin_auth(
            {"pillar": "apex", "host": "rout.be", "method": "GET"})
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
