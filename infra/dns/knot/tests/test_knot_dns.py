#!/usr/bin/env python3
"""Unit tests voor render-fail-closed + template-invarianten (stdlib)."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import render as render_mod  # noqa: E402


class RenderTest(unittest.TestCase):
    def test_missing_token_refused(self):
        with self.assertRaises(SystemExit):
            render_mod.render("secret: __TSIG_SECRET_X__", {}, "ci", "x")

    def test_production_refuses_doc_ip_and_zero_tlsa(self):
        zone = (ROOT / "zones/rout.be.zone").read_text()
        with self.assertRaises(SystemExit):
            render_mod.render(zone, {}, "production", "rout.be.zone")

    def test_production_refuses_short_tsig(self):
        with self.assertRaises(SystemExit):
            render_mod.render("secret: __TSIG_SECRET_A__",
                              {"TSIG_SECRET_A": "kort"}, "production", "x")

    def test_ci_render_ok(self):
        out = render_mod.render("a: __X__", {"X": "1"}, "ci", "x")
        self.assertEqual(out, "a: 1")


class TemplateTest(unittest.TestCase):
    def test_no_private_keys_or_real_secrets(self):
        for p in ROOT.rglob("*"):
            if p.is_file() and p.suffix != ".pyc" and "__pycache__" not in p.parts:
                t = p.read_text(errors="ignore")
                self.assertNotIn("PRIVATE" + " KEY", t, str(p))

    def test_static_validator_passes(self):
        r = subprocess.run([sys.executable, ROOT / "scripts/validate_static.py"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
