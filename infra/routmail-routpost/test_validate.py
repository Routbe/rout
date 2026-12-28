#!/usr/bin/env python3
"""Negative-first tests: every mutation below must make validate.py fail.
The unmutated blueprint must pass, and --apply-ready must stay BLOCKED."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent


def run(root, *args):
    return subprocess.run([sys.executable, str(root / "validate.py"), *args],
                          capture_output=True, text=True, timeout=60)


class BlueprintTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="routmail-routpost-"))
        self.root = self.tmp / "bp"
        shutil.copytree(SRC, self.root,
                        ignore=shutil.ignore_patterns("__pycache__", "test_*.py"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mutate_json(self, fn, name="desired-state.json"):
        p = self.root / name
        data = json.loads(p.read_text())
        fn(data)
        p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    def mutate_text(self, rel, old, new):
        p = self.root / rel
        text = p.read_text()
        self.assertIn(old, text, f"fixture drift: {old!r} not in {rel}")
        p.write_text(text.replace(old, new, 1))

    def assert_fails(self, label):
        r = run(self.root)
        self.assertEqual(r.returncode, 1, f"{label}: expected FAIL, got:\n{r.stdout}")

    # ---- positive controls ----
    def test_blueprint_passes(self):
        r = run(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_apply_ready_is_blocked_not_pass(self):
        r = run(self.root, "--apply-ready")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("BLOCKED", r.stdout)
        self.assertIn("do not apply", r.stdout)

    def test_deterministic_two_runs_identical(self):
        self.assertEqual(run(self.root).stdout, run(self.root).stdout)

    # ---- phase 1 defensive negatives ----
    def test_nullmx_removed_fails(self):
        self.mutate_json(lambda d: d["phase1"]["zones"]["routmail.eu"].__setitem__(
            slice(None), [r for r in d["phase1"]["zones"]["routmail.eu"]
                          if not (r["type"] == "MX" and r["name"] == "routmail.eu")]))
        self.assert_fails("null MX removed")

    def test_spf_softfail_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routpost.eu"]:
                if r["value"] == "v=spf1 -all" and r["name"] == "routpost.eu":
                    r["value"] = "v=spf1 ~all"
        self.mutate_json(fn)
        self.assert_fails("SPF ~all")

    def test_dmarc_none_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routmail.eu"]:
                if r["name"].startswith("_dmarc"):
                    r["value"] = r["value"].replace("p=reject", "p=none")
        self.mutate_json(fn)
        self.assert_fails("DMARC p=none")

    def test_dmarc_relaxed_alignment_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routmail.eu"]:
                if r["name"].startswith("_dmarc"):
                    r["value"] = r["value"].replace("adkim=s", "adkim=r")
        self.mutate_json(fn)
        self.assert_fails("DMARC adkim=r")

    def test_wildcard_dkim_filled_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routpost.eu"]:
                if r["name"].startswith("*._domainkey"):
                    r["value"] = "v=DKIM1; p=AAAA"
        self.mutate_json(fn)
        self.assert_fails("wildcard DKIM non-empty")

    def test_caa_issuemail_allowed_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routmail.eu"]:
                if "issuemail" in r["value"]:
                    r["value"] = '0 issuemail "letsencrypt.org"'
        self.mutate_json(fn)
        self.assert_fails("RFC9495 issuemail allowed")

    def test_caa_wildcard_allowed_fails(self):
        def fn(d):
            for r in d["phase1"]["zones"]["routmail.eu"]:
                if "issuewild" in r["value"]:
                    r["value"] = '0 issuewild "letsencrypt.org"'
        self.mutate_json(fn)
        self.assert_fails("issuewild allowed")

    def test_extra_phase1_record_fails(self):
        self.mutate_json(lambda d: d["phase1"]["zones"]["routmail.eu"].append(
            {"name": "routmail.eu", "ttl": 3600, "type": "A", "value": "REPLACE_X"}))
        self.assert_fails("extra phase1 A record")

    def test_dnssec_weak_algorithm_fails(self):
        self.mutate_json(lambda d: d["phase1"]["dnssec"].__setitem__("algorithm", 8))
        self.assert_fails("DNSSEC alg 8")

    def test_nsec3_iterations_fail(self):
        self.mutate_json(lambda d: d["phase1"]["dnssec"]["nsec3"].__setitem__("iterations", 10))
        self.assert_fails("NSEC3 iterations")

    def test_zone_file_drift_fails(self):
        self.mutate_text("zones/routmail.eu.phase1.zone", "0 .", "10 mx.example.")
        self.assert_fails("zone drift")

    # ---- edge negatives ----
    def test_redirect_302_fails(self):
        self.mutate_text("edge/Caddyfile.phase1", "redir https://rout.be/ 308",
                         "redir https://rout.be/ 302")
        self.assert_fails("302 instead of 308")

    def test_redirect_reflects_uri_fails(self):
        self.mutate_text("edge/Caddyfile.phase1", "redir https://rout.be/ 308",
                         "redir https://rout.be{uri} 308")
        self.assert_fails("redirect reflects uri")

    def test_ip_log_fails(self):
        self.mutate_text("edge/Caddyfile.phase1", "output discard",
                         "output file /var/log/access.log")
        self.assert_fails("IP access log")

    def test_hsts_without_preload_fails(self):
        self.mutate_text("edge/Caddyfile.phase1", "; preload\"", "\"")
        self.assert_fails("HSTS no preload")

    def test_referrer_policy_weakened_fails(self):
        self.mutate_text("edge/Caddyfile.phase1", 'Referrer-Policy "no-referrer"',
                         'Referrer-Policy "origin"')
        self.assert_fails("referrer origin")

    def test_noindex_removed_fails(self):
        self.mutate_text("edge/Caddyfile.phase2",
                         'X-Robots-Tag "noindex, nofollow, noarchive"',
                         'X-Robots-Tag "index"')
        self.assert_fails("protocol subdomain indexable")

    # ---- phase 2 routmail negatives ----
    def test_disk_queue_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["forwarding"].__setitem__("disk_queue", True))
        self.assert_fails("disk queue")

    def test_catch_all_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["alias"].__setitem__("catch_all", True))
        self.assert_fails("catch-all")

    def test_tombstone_reuse_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["alias"]["tombstone"].__setitem__("reuse_ever", True))
        self.assert_fails("tombstone reuse")

    def test_bare_lf_accepted_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["crlf_anti_smuggling"].__setitem__("bare_lf", "accept"))
        self.assert_fails("bare LF accepted")

    def test_bdat_enabled_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["crlf_anti_smuggling"].__setitem__("chunking_bdat", True))
        self.assert_fails("BDAT on")

    def test_arc_off_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["arc"].__setitem__("seal_on_forward", False))
        self.assert_fails("ARC off")

    def test_openpgp_key_on_disk_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["openpgp"].__setitem__(
            "key_material", "disk /var/lib/keys"))
        self.assert_fails("OpenPGP key on disk")

    def test_plaintext_fallback_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["tls"].__setitem__(
            "plaintext_fallback_for_dane_or_mta_sts_destinations", True))
        self.assert_fails("plaintext fallback")

    def test_destination_in_logs_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routmail"]["kr2_routing"].__setitem__(
            "destination_in_logs", True))
        self.assert_fails("destination in logs")

    def test_single_dkim_fails(self):
        def fn(d):
            d["phase2"]["routmail"]["zone"] = [
                r for r in d["phase2"]["routmail"]["zone"]
                if "rsa2048-2027" not in r["name"]]
        self.mutate_json(fn)
        self.assert_fails("single DKIM")

    def test_real_ip_in_zone_fails(self):
        def fn(d):
            for r in d["phase2"]["routmail"]["zone"]:
                if r["name"] == "mx1.routmail.eu" and r["type"] == "A":
                    r["value"] = "192.0.2.1"
        self.mutate_json(fn)
        self.assert_fails("guessed real IP")

    def test_tlsa_downgrade_fails(self):
        def fn(d):
            for r in d["phase2"]["routmail"]["zone"]:
                if r["type"] == "TLSA":
                    r["value"] = r["value"].replace("3 1 1", "3 1 2")
        self.mutate_json(fn)
        self.assert_fails("TLSA 3 1 2")

    # ---- phase 2 routpost negatives ----
    def test_tracking_pixel_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["anti_tracking"].__setitem__("open_pixel", True))
        self.assert_fails("open pixel")

    def test_external_images_fail(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["anti_tracking"].__setitem__("external_images", True))
        self.assert_fails("external images")

    def test_breaker_raised_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["breaker"].__setitem__(
            "complaint_rate_percent_max_exclusive", 0.3))
        self.assert_fails("breaker 0.3")

    def test_rfc8058_removed_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["rfc8058"].__setitem__(
            "list_unsubscribe_post", ""))
        self.assert_fails("RFC8058 removed")

    def test_single_opt_in_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["gdpr_proof"].__setitem__(
            "consent", "single opt-in"))
        self.assert_fails("single opt-in")

    def test_alignment_subdomain_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["alignment"].__setitem__(
            "return_path_domain", "bounce.routpost.eu"))
        self.assert_fails("Return-Path subdomain breaks aspf=s")

    def test_sandbox_send_fails(self):
        self.mutate_json(lambda d: d["phase2"]["routpost"]["sandbox"].__setitem__(
            "send_from_preview", True))
        self.assert_fails("send from preview")

    def test_mta_sts_testing_mode_fails(self):
        self.mutate_text("mta-sts/routpost.eu.txt", "mode: enforce", "mode: testing")
        self.assert_fails("MTA-STS testing")

    # ---- BIMI / JSON-LD / well-known negatives ----
    def test_bimi_script_fails(self):
        self.mutate_text("well-known/bimi.svg", "</svg>", "<script>alert(1)</script></svg>")
        self.assert_fails("BIMI script")

    def test_bimi_wrong_profile_fails(self):
        self.mutate_text("well-known/bimi.svg", 'baseProfile="tiny-ps"', 'baseProfile="tiny"')
        self.assert_fails("BIMI profile")

    def test_bimi_external_image_fails(self):
        self.mutate_text("well-known/bimi.svg", "</svg>",
                         '<image href="https://example.invalid/x.png"/></svg>')
        self.assert_fails("BIMI external image")

    def test_bimi_one_colour_fails(self):
        p = self.root / "well-known" / "bimi.svg"
        p.write_text(p.read_text().replace("#f4f1e6", "#101418").replace("#8fbf6f", "#101418"))
        self.assert_fails("BIMI one colour")

    def test_bimi_record_with_cert_url_fails(self):
        def fn(d):
            for r in d["phase2"]["routpost"]["zone"]:
                if "_bimi" in r["name"]:
                    r["value"] = r["value"].replace("a=", "a=https://example.invalid/vmc.pem")
        self.mutate_json(fn)
        self.assert_fails("BIMI a= filled before VMC gate")

    def test_jsonld_person_fails(self):
        def fn(g):
            g["@graph"].append({"@type": "Person", "name": "Private Person"})
        self.mutate_json(fn, name="well-known/graph.jsonld")
        self.assert_fails("JSON-LD Person node")

    def test_jsonld_given_name_fails(self):
        def fn(g):
            g["@graph"][1]["givenName"] = "Private"
        self.mutate_json(fn, name="well-known/graph.jsonld")
        self.assert_fails("JSON-LD givenName")

    def test_security_txt_expired_window_fails(self):
        self.mutate_text("well-known/security.txt", "Expires: 2027-", "Expires: 2020-")
        self.assert_fails("security.txt stale")

    def test_robots_allow_fails(self):
        self.mutate_text("well-known/robots.txt", "Disallow: /", "Allow: /")
        self.assert_fails("robots allow")

    def test_status_claims_live_fails(self):
        self.mutate_json(lambda d: d.__setitem__("status", "live"))
        self.assert_fails("status live")

    def test_unknown_top_level_key_fails(self):
        self.mutate_json(lambda d: d.__setitem__("surprise", True))
        self.assert_fails("unknown key")

    def test_duplicate_json_key_fails(self):
        p = self.root / "desired-state.json"
        p.write_text('{"schema": "x", "schema": "y"}\n')
        self.assert_fails("duplicate JSON key")


if __name__ == "__main__":
    unittest.main(verbosity=2)
