import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "mail_exit_check", ROOT / "infra" / "scripts" / "mail-exit-check.py")
chk = importlib.util.module_from_spec(spec)
sys.modules["mail_exit_check"] = chk
spec.loader.exec_module(chk)


def load_all():
    reg = json.loads((ROOT / "infra/mail/domains.json").read_text())
    dns = json.loads((ROOT / "infra/mail/dns-desired.json").read_text())
    policies = {d["domain"]: (ROOT / "infra/mail/mta-sts"
                               / f"{d['domain']}.txt").read_text()
                for d in reg["domains"]}
    toml = ((ROOT / "infra/scripts/stalwart-ci.py").read_text()
            + (ROOT / ".github/workflows/mail-stalwart.yml").read_text())
    return reg, dns, policies, toml


class MailExitTest(unittest.TestCase):
    def setUp(self):
        self.reg, self.dns, self.policies, self.toml = load_all()

    def errors(self, reg=None, dns=None, policies=None, toml=None):
        return chk.check(reg or self.reg, dns or self.dns,
                         policies or self.policies, toml or self.toml)

    def test_desired_state_is_consistent(self):
        self.assertEqual(self.errors(), [])

    def test_all_owned_domains_present_ik_me_absent(self):
        names = {d["domain"] for d in self.reg["domains"]}
        self.assertEqual(names, chk.EXPECTED_DOMAINS)
        self.assertNotIn("ik.me", names)

    def test_defaults_preserve_today(self):
        flags = self.reg["feature_flags"]
        self.assertEqual(flags["MAIL_TRANSPORT"], "infomaniak-smtp")
        self.assertEqual(flags["MAIL_ALIAS_PROVIDER"], "disabled")
        self.assertIn(flags["MAIL_EGRESS_MODE"], ("direct", "wireguard-relay"))

    def test_mutant_legacy_alias_provider_refused(self):
        # The retired third-party alias provider must never come back as
        # the desired-state default; only disabled -> stalwart is allowed.
        reg = copy.deepcopy(self.reg)
        reg["feature_flags"]["MAIL_ALIAS_PROVIDER"] = "improvmx"
        self.assertTrue(any("MAIL_ALIAS_PROVIDER" in e for e in self.errors(reg=reg)))

    def test_mutant_dmarc_none_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["dmarc"]["p"] = "none"
        self.assertTrue(any("DMARC p" in e for e in self.errors(reg=reg)))

    def test_mutant_spf_softfail_refused(self):
        dns = copy.deepcopy(self.dns)
        for rec in dns["zones"]["rout.be"]:
            if rec["value"] == "v=spf1 mx -all":
                rec["value"] = "v=spf1 mx ~all"
        self.assertTrue(any("SPF" in e for e in self.errors(dns=dns)))

    def test_mutant_single_dkim_algorithm_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["dkim_algorithms"] = ["rsa2048"]
        self.assertTrue(any("DKIM must be dual" in e
                            for e in self.errors(reg=reg)))
        dns = copy.deepcopy(self.dns)
        dns["zones"]["dlp.li"] = [
            r for r in dns["zones"]["dlp.li"] if "ed25519" not in r["name"]]
        self.assertTrue(any("Ed25519" in e for e in self.errors(dns=dns)))

    def test_mutant_mta_sts_testing_refused(self):
        policies = dict(self.policies)
        policies["rout.be"] = policies["rout.be"].replace(
            "mode: enforce", "mode: testing")
        self.assertTrue(any("MTA-STS policy must enforce" in e
                            for e in self.errors(policies=policies)))

    def test_mutant_catch_all_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["catch_all"] = True
        self.assertTrue(any("catch-all" in e for e in self.errors(reg=reg)))

    def test_mutant_improvmx_mx_refused(self):
        dns = copy.deepcopy(self.dns)
        for rec in dns["zones"]["dlp.li"]:
            if rec["type"] == "MX" and rec["value"].startswith("10 "):
                rec["value"] = "10 mx1.improvmx.com."
        errs = self.errors(dns=dns)
        self.assertTrue(any("improvmx" in e for e in errs))

    def test_mutant_unencrypted_queue_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["queue_encryption_at_rest"] = False
        self.assertTrue(any("queue" in e for e in self.errors(reg=reg)))

    def test_mutant_dane_outbound_off_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["dane_tlsa"]["outbound"] = False
        self.assertTrue(any("DANE" in e for e in self.errors(reg=reg)))

    def test_mutant_per_stream_dkim_selectors_refused(self):
        # Stalwart keeps at most one active key per algorithm/domain;
        # auth-*/system-* pairs cannot all sign, so they are refused.
        dns = copy.deepcopy(self.dns)
        for rec in dns["zones"]["rout.be"]:
            if rec["name"].startswith("default-"):
                rec["name"] = rec["name"].replace("default-", "auth-", 1)
        self.assertTrue(any("DKIM selectors must be exactly" in e
                            for e in self.errors(dns=dns)))

    def test_placeholders_block_apply_ready_but_not_check(self):
        ph = chk.placeholders(self.reg, self.dns)
        self.assertTrue(ph, "staging placeholders must be enumerated")
        self.assertEqual(chk.main(["--check"]), 0)
        self.assertEqual(chk.main(["--apply-ready"]), 1)

    def test_runbook_and_relay_exist(self):
        runbook = (ROOT / "infra/mail/CUTOVER-RUNBOOK.md").read_text()
        for token in ("zero-loss", "Rollback", "port 25", "PTR",
                      "wireguard-relay", "akkoord"):
            self.assertIn(token.lower(), runbook.lower())
        relay = (ROOT / "infra/mail/wireguard/README.md").read_text()
        self.assertIn("PROXY", relay)
        self.assertIn("no fallback", relay.lower())


if __name__ == "__main__":
    unittest.main()
