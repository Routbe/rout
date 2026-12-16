"""Golf-4 desired state: BIMI/CAA/DNSSEC/warmup/max_age mutants refused."""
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


class DesiredStateTest(unittest.TestCase):
    def setUp(self):
        self.reg, self.dns, self.policies, self.toml = load_all()

    def errors(self, reg=None, dns=None, policies=None):
        return chk.check(reg or copy.deepcopy(self.reg),
                         dns or copy.deepcopy(self.dns),
                         policies or dict(self.policies), self.toml)

    def test_basis_green_and_dnssec_placeholders_block_apply_ready(self):
        self.assertEqual(self.errors(), [])
        ph = chk.placeholders(self.reg, self.dns)
        self.assertIn("REPLACE_DNSSEC_DS_DIGEST", ph)
        self.assertNotIn("PENDING_BIMI_CERT_DECISION", ph)

    def test_bimi_foreign_logo_and_empty_cert_refused(self):
        dns = copy.deepcopy(self.dns)
        for rec in dns["zones"]["rout.be"]:
            if rec["name"].startswith("default._bimi"):
                rec["value"] = "v=BIMI1; l=https://evil.example/logo.svg; a="
        self.assertTrue(any("BIMI" in e for e in self.errors(dns=dns)))
        reg = copy.deepcopy(self.reg)
        reg["policy"]["bimi"]["required_before_cutover"] = True
        self.assertTrue(any("BIMI" in e for e in self.errors(reg=reg)))

    def test_caa_extra_ca_and_ungated_publish_refused(self):
        dns = copy.deepcopy(self.dns)
        dns["zones"]["dlp.li"].append(
            {"name": "dlp.li", "type": "CAA", "ttl": 300,
             "value": '0 issue "digicert.com"'})
        self.assertTrue(any("CAA" in e for e in self.errors(dns=dns)))
        reg = copy.deepcopy(self.reg)
        reg["policy"]["caa"]["publish_gate"] = "publish-now"
        self.assertTrue(any("CAA" in e for e in self.errors(reg=reg)))

    def test_dnssec_unsigned_zone_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["dnssec"]["required"] = False
        self.assertTrue(any("DNSSEC" in e for e in self.errors(reg=reg)))
        dns = copy.deepcopy(self.dns)
        dns["dnssec"]["rout.be"]["ds_digest"] = "not-a-digest"
        self.assertTrue(any("DNSSEC" in e for e in self.errors(dns=dns)))

    def test_warmup_thresholds_and_caps_refused(self):
        for mutate in (
                lambda w: w.__setitem__("bounce_rate_pause_pct", 5),
                lambda w: w.__setitem__("complaint_rate_pause_pct", 1),
                lambda w: w.__setitem__(
                    "auth_stream_is_never_warmup_traffic", False),
                lambda w: w["stages"][0].__setitem__(
                    "max_per_domain_per_day", 10000),
                lambda w: w.__setitem__("stages", w["stages"][:3])):
            reg = copy.deepcopy(self.reg)
            mutate(reg["policy"]["warmup"])
            self.assertTrue(any("warmup" in e or "auth stream" in e
                                for e in self.errors(reg=reg)))

    def test_max_age_shortening_refused(self):
        reg = copy.deepcopy(self.reg)
        reg["policy"]["mta_sts_max_age_after_soak"] = 86400
        self.assertTrue(any("max_age" in e for e in self.errors(reg=reg)))
        policies = dict(self.policies)
        policies["rout.be"] = policies["rout.be"].replace(
            "max_age: 86400", "max_age: 3600")
        self.assertTrue(any("max_age" in e
                            for e in self.errors(policies=policies)))
        policies["rout.be"] = policies["rout.be"].replace(
            "max_age: 3600", "max_age: 604800")
        self.assertEqual(self.errors(policies=policies), [])


if __name__ == "__main__":
    unittest.main()
