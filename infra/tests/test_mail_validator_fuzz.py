"""Bounded mutation fuzz for mail-exit-check.check() (seed fixed).

Invariant: every weakening of DMARC/SPF/DKIM/MTA-STS/DANE/catch-all/
encryption/transport is refused, and no type mutation crashes check()
(a crash is fail-closed but not an auditable REFUSED verdict).
2000 iterations, well under a second; no randomness across runs.
"""
import copy
import importlib.util
import json
import random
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


WEAKENINGS = [
    ("dmarc_p", lambda r: r["policy"]["dmarc"].__setitem__("p", "none")),
    ("spf_soft", lambda r: r["policy"].__setitem__("spf_qualifier", "~all")),
    ("dkim_single", lambda r: r["policy"].__setitem__(
        "dkim_algorithms", ["rsa2048"])),
    ("mtasts_testing", lambda r: r["policy"].__setitem__(
        "mta_sts_mode", "testing")),
    ("tlsa_usage", lambda r: r["policy"]["dane_tlsa"].__setitem__("usage", 2)),
    ("catch_all", lambda r: r["policy"].__setitem__("catch_all", True)),
    ("queue_plain", lambda r: r["policy"].__setitem__(
        "queue_encryption_at_rest", False)),
    ("transport_brevo", lambda r: r["feature_flags"].__setitem__(
        "MAIL_TRANSPORT", "brevo")),
    ("egress_provider", lambda r: r["feature_flags"].__setitem__(
        "MAIL_EGRESS_MODE", "brevo")),
]

TYPE_MUTATIONS = [None, 0, "x", [], {}, True, 3.14]


class MailValidatorFuzzTest(unittest.TestCase):
    def setUp(self):
        self.reg, self.dns, self.policies, self.toml = load_all()

    def test_basis_is_green(self):
        self.assertEqual(
            chk.check(copy.deepcopy(self.reg), copy.deepcopy(self.dns),
                      dict(self.policies), self.toml), [])

    def test_all_weakenings_refused(self):
        for name, mutate in WEAKENINGS:
            reg = copy.deepcopy(self.reg)
            mutate(reg)
            errors = chk.check(reg, copy.deepcopy(self.dns),
                               dict(self.policies), self.toml)
            self.assertTrue(errors, f"weakening accepted: {name}")

    def test_type_mutations_never_crash(self):
        rng = random.Random(20261215)
        for i in range(2000):
            reg = copy.deepcopy(self.reg)
            dns = copy.deepcopy(self.dns)
            policies = dict(self.policies)
            target = rng.choice(
                [reg["policy"], reg["feature_flags"], reg, dns])
            key = rng.choice(list(target.keys()))
            target[key] = rng.choice(TYPE_MUTATIONS)
            try:
                errors = chk.check(reg, dns, policies, self.toml)
            except Exception as exc:  # noqa: BLE001 - crash is the failure
                self.fail(f"crash at iteration {i} key={key}: "
                          f"{type(exc).__name__}: {exc}")
            self.assertIsInstance(errors, list)

    def test_top_level_type_mutations_never_crash(self):
        for bad in TYPE_MUTATIONS + [b"bytes", (1, 2)]:
            self.assertTrue(chk.check(bad, self.dns, self.policies, self.toml))
            self.assertTrue(chk.check(self.reg, bad, self.policies, self.toml))
            self.assertTrue(chk.check(self.reg, self.dns, bad, self.toml))
            self.assertTrue(chk.check(self.reg, self.dns, self.policies, bad))


if __name__ == "__main__":
    unittest.main()
