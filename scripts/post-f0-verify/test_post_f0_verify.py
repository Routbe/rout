#!/usr/bin/env python3
"""Negative + positive fixture tests for the post-F0 verify machine.

Every bad fixture MUST fail; a checker that passes a bad fixture is
theatre. Run: python3 -m unittest scripts/post-f0-verify/test_post_f0_verify.py
or python3 scripts/post-f0-verify/test_post_f0_verify.py
"""
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NOW = "2026-12-20T20:00:00+00:00"


def run(script, *args):
    proc = subprocess.run(
        [sys.executable, str(HERE / script), *args],
        cwd=ROOT, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


class EnvNamesDiff(unittest.TestCase):
    def diff(self, fixture, count):
        return run("env_names_diff.py", "--vercel-names",
                   f"scripts/post-f0-verify/fixtures/env/{fixture}",
                   "--inventory",
                   "scripts/post-f0-verify/fixtures/env/inventory.json",
                   "--expected-count", str(count))

    def test_good(self):
        code, out = self.diff("vercel-names-good.txt", 6)
        self.assertEqual(code, 0, out)

    def test_default_expected_count_is_165(self):
        code, out = run("env_names_diff.py", "--vercel-names",
                        "scripts/post-f0-verify/fixtures/env/vercel-names-good.txt",
                        "--inventory",
                        "scripts/post-f0-verify/fixtures/env/inventory.json")
        self.assertEqual(code, 1, out)
        self.assertIn("expected 165", out)

    def test_unknown_name_fails(self):
        code, out = self.diff("vercel-names-unknown.txt", 2)
        self.assertEqual(code, 1, out)
        self.assertIn("TOTALLY_NEW_SECRET", out)

    def test_value_leak_fails(self):
        code, out = self.diff("vercel-names-value-leak.txt", 0)
        self.assertEqual(code, 1, out)

    def test_secret_recreate_config_fails(self):
        code, out = self.diff("vercel-names-secret-recreate.txt", 1)
        self.assertEqual(code, 1, out)
        self.assertIn("DATABASE_AUTH_URL", out)

    def test_duplicate_fails(self):
        code, out = self.diff("vercel-names-duplicate.txt", 1)
        self.assertEqual(code, 1, out)


class DnsWebpki(unittest.TestCase):
    def dns(self, fixture):
        return run("dns_webpki_check.py", "--fixture",
                   f"scripts/post-f0-verify/fixtures/dns/{fixture}.json",
                   "--now", NOW)

    def test_good(self):
        code, out = self.dns("good")
        self.assertEqual(code, 0, out)

    def test_bad_fixtures_fail(self):
        for fixture in ("bad-wildcard", "bad-caa-no-accounturi",
                        "bad-caa-http01", "bad-dnssec", "bad-ur-vendor",
                        "bad-atproto-mismatch", "bad-tls-expiry"):
            with self.subTest(fixture=fixture):
                code, out = self.dns(fixture)
                self.assertEqual(code, 1, out)


class PostDeploySmoke(unittest.TestCase):
    def smoke(self, fixture, *extra):
        return run("post_deploy_smoke.py", "--fixture",
                   f"scripts/post-f0-verify/fixtures/smoke/{fixture}.json",
                   "--now", NOW, *extra)

    def test_good(self):
        code, out = self.smoke("good")
        self.assertEqual(code, 0, out)

    def test_bad_fixtures_fail(self):
        for fixture in ("bad-totp-no-lockout", "bad-totp-success",
                        "bad-timers-14", "bad-timer-na", "bad-shared-brevo",
                        "bad-shared-fingerprint", "bad-vendor-header"):
            with self.subTest(fixture=fixture):
                code, out = self.smoke(fixture)
                self.assertEqual(code, 1, out)

    def test_missing_evidence_is_incomplete_never_pass(self):
        code, out = self.smoke("incomplete-no-totp")
        self.assertEqual(code, 2, out)

    def test_admin_marker_and_vendor_ref_in_bundle_fail(self):
        code, out = self.smoke(
            "good", "--bundle-dir",
            "scripts/post-f0-verify/fixtures/bundle-bad")
        self.assertEqual(code, 1, out)
        self.assertIn("AdminTrustReviews", out)
        self.assertIn("vercel.app", out)

    def test_timers_show_text_parses(self):
        sys.path.insert(0, str(HERE))
        import post_deploy_smoke
        text = (HERE / "fixtures/smoke/timers-show.txt").read_text()
        timers = post_deploy_smoke.parse_timers_text(text)
        self.assertEqual(sorted(timers),
                         sorted(post_deploy_smoke.EXPECTED_TIMERS))
        self.assertEqual(len(timers), 15)


if __name__ == "__main__":
    unittest.main(verbosity=2)
