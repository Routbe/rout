import base64
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "stalwart_ci", ROOT / "infra" / "scripts" / "stalwart-ci.py")
ci = importlib.util.module_from_spec(spec)
sys.modules["stalwart_ci"] = ci
spec.loader.exec_module(ci)


class DesiredStateTest(unittest.TestCase):
    def setUp(self):
        self.reg, self.dns, self.policies = ci.load_desired()

    def test_desired_state_validates(self):
        domains = ci.validate_desired(self.reg, self.dns, self.policies)
        self.assertEqual(len(domains), 7)

    def test_mutant_dmarc_relaxed_refused(self):
        dns = copy.deepcopy(self.dns)
        for rec in dns["zones"]["rout.be"]:
            if rec["name"] == "_dmarc.rout.be":
                rec["value"] = rec["value"].replace("adkim=s", "adkim=r")
        with self.assertRaises(ci.Refused):
            ci.validate_desired(self.reg, dns, self.policies)

    def test_mutant_mta_sts_testing_refused(self):
        policies = dict(self.policies)
        policies["rout.be"] = policies["rout.be"].replace(
            "mode: enforce", "mode: testing")
        with self.assertRaises(ci.Refused):
            ci.validate_desired(self.reg, self.dns, policies)

    def test_mutant_extra_dkim_selector_refused(self):
        dns = copy.deepcopy(self.dns)
        dns["zones"]["rout.be"].append({
            "name": "auth-rsa._domainkey.rout.be", "type": "TXT",
            "ttl": 300, "value": "v=DKIM1; k=rsa; p=REPLACE"})
        with self.assertRaises(ci.Refused):
            ci.validate_desired(self.reg, dns, self.policies)

    def test_mutant_tlsa_usage_refused(self):
        dns = copy.deepcopy(self.dns)
        for rec in dns["mx_host_records"]:
            if rec["type"] == "TLSA":
                rec["value"] = rec["value"].replace("3 1 1", "2 1 1", 1)
                break
        with self.assertRaises(ci.Refused):
            ci.validate_desired(self.reg, dns, self.policies)


class PlanTest(unittest.TestCase):
    def test_plan_shape(self):
        reg, dns, policies = ci.load_desired()
        domains = ci.validate_desired(reg, dns, policies)
        ops = ci.build_plan(reg, domains)
        by_object = {op["object"]: op for op in ops}
        self.assertEqual(set(by_object["Domain"]["value"]),
                         {ci.dom_ref(d) for d in domains})
        for value in by_object["Domain"]["value"].values():
            self.assertEqual(value["subAddressing"], {"@type": "Disabled"})
            self.assertNotIn("catchAllAddress", value)
            self.assertEqual(value["dkimManagement"], {"@type": "Manual"})
        dkim = by_object["DkimSignature"]["value"]
        self.assertEqual(len(dkim), 14)  # dual pair x 7 domains
        variants = sorted(v["@type"] for v in dkim.values())
        self.assertEqual(variants.count("Dkim1Ed25519Sha256"), 7)
        self.assertEqual(variants.count("Dkim1RsaSha256"), 7)
        self.assertTrue(all(v["stage"] == "active" for v in dkim.values()))
        self.assertTrue(all(v["privateKey"]["@type"] == "File"
                            for v in dkim.values()))

    def test_settings_shape(self):
        ops = ci.build_settings()
        by_object = {op["object"]: op for op in ops}
        self.assertEqual(by_object["MtaSts"]["value"]["mode"], "enforce")
        tls = by_object["MtaTlsStrategy"]["value"]["tls-default"]
        self.assertFalse(tls["allowInvalidCerts"])
        self.assertEqual(tls["dane"], "optional")
        self.assertEqual(tls["mtaSts"], "optional")
        self.assertEqual(
            by_object["MtaOutboundStrategy"]["value"]["tls"]["else"],
            "'default'")
        dmarc = by_object["SenderAuth"]["value"]["dmarcVerify"]
        self.assertEqual(dmarc["match"]["0"]["then"], "strict")
        self.assertEqual(dmarc["match"]["0"]["if"], "local_port == 25")

    def test_accounts_exact_alias(self):
        reg, _, _ = ci.load_desired()
        mailboxes = [m for e in reg["domains"] for m in e["mailboxes"]]
        accounts = ci.build_accounts(reg, {m: "x" for m in mailboxes})
        hallo = next(v for v in accounts.values()
                     if v["name"] == "hallo")
        aliases = {a["name"]: a["enable"]
                   for a in hallo["aliases"].values()}
        self.assertEqual(aliases, {"ci-member": True,
                                   "ci-disabled": False})


class DkimVerifyTest(unittest.TestCase):
    """Sign a fixture message with openssl, verify with the harness.

    The container CI is the ground truth for Stalwart's signer; this
    pins the verifier's canonicalisation against regressions.
    """

    def _sign(self, alg, key, header_input):
        if alg == "rsa":
            return subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(key)],
                input=header_input, capture_output=True,
                check=True).stdout
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(hashlib.sha256(header_input).digest())
            digest_file = fh.name
        try:
            return subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(key),
                 "-rawin", "-in", digest_file],
                capture_output=True, check=True).stdout
        finally:
            Path(digest_file).unlink(missing_ok=True)

    def test_dual_sign_verify_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            public = {}
            keys = {}
            for alg in ("ed25519", "rsa"):
                p_value = ci.generate_dkim_keypair(td, "rout.be", alg)
                public[("rout.be", ci.SELECTORS[alg])] = (alg, p_value)
                keys[alg] = Path(td) / f"rout.be-{alg}.key"
            body = b"Exit E test body\r\nsecond line\r\n"
            bh = base64.b64encode(hashlib.sha256(
                ci.canon_body(body, "relaxed")).digest()).decode()
            base_headers = (
                b"From: system@rout.be\r\n"
                b"To: ci-member@rout.be\r\n"
                b"Subject: fixture\r\n"
                b"Date: Tue, 15 Dec 2026 18:00:00 +0100\r\n"
                b"Message-ID: <fixture@rout.be>\r\n")
            signed = "from:to:subject:date:message-id"
            sig_headers = b""
            for alg in ("ed25519", "rsa"):
                a = "ed25519-sha256" if alg == "ed25519" else "rsa-sha256"
                header = (
                    f"DKIM-Signature: v=1; a={a}; c=relaxed/relaxed; "
                    f"d=rout.be; s={ci.SELECTORS[alg]}; h={signed}; "
                    f"bh={bh}; b=").encode()
                # Header hash input: signed headers + this header with
                # empty b=, exactly as the verifier reconstructs it.
                probe = header + b"\r\n" + base_headers + b"\r\n" + body
                data, tags, _ = ci.dkim_header_input(probe, 0)
                sig = base64.b64encode(
                    self._sign(alg, keys[alg], data)).decode()
                sig_headers += header + sig.encode() + b"\r\n"
            raw = sig_headers + base_headers + b"\r\n" + body
            verified = ci.verify_dkim(raw, public)
            self.assertEqual(sorted(a for a, _, _ in verified),
                             ["ed25519-sha256", "rsa-sha256"])
            with self.assertRaises(ci.Refused):
                ci.verify_dkim(raw + b"tampered\r\n", public)


if __name__ == "__main__":
    unittest.main()
