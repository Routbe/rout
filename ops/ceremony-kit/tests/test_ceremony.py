#!/usr/bin/env python3
"""Fase 0 ceremony-kit tests. Stdlib only, fake vectors only."""
import copy
import hashlib
import importlib.util
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "ceremony", os.path.join(HERE, "..", "ceremony.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

GOOD_SIM = {
    "mounts": [
        {"source": "overlay", "target": "/", "fstype": "overlay", "options": "rw"},
        {"source": "/dev/sdb1", "target": "/media/live", "fstype": "iso9660",
         "options": "ro"},
    ],
    "swaps": [],
    "interfaces": [{"name": "lo", "state": "unknown"},
                   {"name": "eth0", "state": "down"}],
    "rfkill": [{"type": "wlan", "state": 0}, {"type": "bluetooth", "state": 2}],
    "default_route": False,
}
FAKE = b"FAKE-TEST-ONLY-not-a-real-root-0123456789"
COEFF = bytes((i * 37 + 11) % 256 for i in range(len(FAKE)))


class Preflight(unittest.TestCase):
    def test_good_sim_passes(self):
        self.assertTrue(c.preflight_simulated(copy.deepcopy(GOOD_SIM))["ok"])

    def _bad(self, mutate):
        sim = copy.deepcopy(GOOD_SIM)
        mutate(sim)
        self.assertFalse(c.preflight_simulated(sim)["ok"])

    def test_internal_disk_rw_fails(self):
        self._bad(lambda s: s["mounts"].append(
            {"source": "/dev/nvme0n1p2", "target": "/mnt", "fstype": "ext4",
             "options": "rw"}))

    def test_internal_disk_not_ro_fails(self):
        self._bad(lambda s: s["mounts"].append(
            {"source": "/dev/sda1", "target": "/mnt", "fstype": "ext4",
             "options": "relatime"}))

    def test_swap_fails(self):
        self._bad(lambda s: s.update(swaps=["/dev/sda3"]))

    def test_interface_up_fails(self):
        self._bad(lambda s: s["interfaces"].append(
            {"name": "wlan0", "state": "up"}))

    def test_wifi_unblocked_fails(self):
        self._bad(lambda s: s.update(rfkill=[{"type": "wlan", "state": 1}]))

    def test_bluetooth_unblocked_fails(self):
        self._bad(lambda s: s.update(rfkill=[{"type": "bluetooth", "state": 1}]))

    def test_unknown_rfkill_state_fails_closed(self):
        self._bad(lambda s: s.update(rfkill=[{"type": "wlan", "state": 9}]))

    def test_default_route_fails(self):
        self._bad(lambda s: s.update(default_route=True))

    def test_missing_key_fails_closed(self):
        self._bad(lambda s: s.pop("swaps"))

    def test_extra_key_fails_closed(self):
        self._bad(lambda s: s.update(extra=True))

    def test_malformed_mount_fails_closed(self):
        self._bad(lambda s: s.update(mounts=[{"source": "/dev/sda1"}]))


class StepsAndHardware(unittest.TestCase):
    def test_steps_pinned_and_ordered(self):
        self.assertEqual(len(c.STEPS), 10)
        self.assertEqual([s[0][:2] for s in c.STEPS],
                         ["%02d" % i for i in range(1, 11)])
        self.assertEqual(
            c.steps_sha256(),
            "b01fcbef9f275c9921dfbd2b1d0b34dce626d9ad3ebf5f445695b70874b4aad4")

    def test_revocation_before_export(self):
        ids = [s[0] for s in c.STEPS]
        self.assertLess(ids.index("06-revocation"), ids.index("08-export-public"))
        self.assertLess(ids.index("01-preflight"), ids.index("04-pq-age-root"))

    def test_hardware_checklist_covers_nitrokey_and_tkey(self):
        blob = "\n".join(c.HARDWARE_CHECKLIST)
        for needle in ("Nitrokey 3", "attestation", "TKey", "touch",
                       "serial", "spare"):
            self.assertIn(needle, blob)

    def test_revocation_template(self):
        fp = hashlib.sha256(b"fake-public").hexdigest()
        out = c.revocation_template(fp)
        self.assertIn(fp, out)
        self.assertIn("ROUT / Delplanche", out)
        with self.assertRaises(ValueError):
            c.revocation_template("not-a-fingerprint")


class Split(unittest.TestCase):
    def test_ram_roundtrip_all_pairs(self):
        self.assertTrue(c.ram_roundtrip(FAKE, coeff=COEFF))

    def test_ram_roundtrip_random_coeff(self):
        for _ in range(20):
            self.assertTrue(c.ram_roundtrip(FAKE))

    def test_single_share_refused(self):
        shares = c.split_secret(FAKE, coeff=COEFF)
        with self.assertRaises(ValueError):
            c.combine_shares([shares[0]])

    def test_duplicate_share_refused(self):
        shares = c.split_secret(FAKE, coeff=COEFF)
        with self.assertRaises(ValueError):
            c.combine_shares([shares[0], shares[0]])

    def test_tampered_share_refused(self):
        shares = c.split_secret(FAKE, coeff=COEFF)
        bad = shares[1].replace("index: 2", "index: 3")
        with self.assertRaises(ValueError):
            c.combine_shares([shares[0], bad])

    def test_mixed_secrets_refused(self):
        a = c.split_secret(FAKE, coeff=COEFF)
        b = c.split_secret(b"FAKE-other-secret-value-0123456789ab",
                           coeff=bytes(range(36)))
        with self.assertRaises(ValueError):
            c.combine_shares([a[0], b[1]])

    def test_empty_secret_refused(self):
        with self.assertRaises(ValueError):
            c.split_secret(b"")

    def test_share_is_not_the_secret(self):
        for share in c.split_secret(FAKE, coeff=COEFF):
            self.assertNotIn(FAKE.decode(), share)


class ExportScanner(unittest.TestCase):
    def _export(self, files):
        d = tempfile.mkdtemp()
        for name, content in files.items():
            mode = "wb" if isinstance(content, bytes) else "w"
            with open(os.path.join(d, name), mode) as fh:
                fh.write(content)
        return d

    def test_clean_public_export_passes(self):
        fp = hashlib.sha256(b"fake-public").hexdigest()
        d = self._export({
            "public-key.txt": "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n",
            "fingerprints.txt": "root-sha256: %s\n" % fp,
            "ceremony-log.txt": "ceremony completed offline\n",
        })
        self.assertEqual(c.scan_export_dir(d), [])
        self.assertIn("public-key.txt", c.manifest_for(d))

    def test_age_secret_rejected(self):
        fake = "AGE-" + "SECRET-" + "KEY-1" + "q" * 58
        d = self._export({"public-key.txt": fake + "\n"})
        self.assertTrue(c.scan_export_dir(d))

    def test_pem_private_rejected(self):
        fake = "-----BEGIN EC " + "PRIVATE" + " KEY-----\nZm9v\n"
        d = self._export({"public-key.txt": fake})
        self.assertTrue(c.scan_export_dir(d))

    def test_share_payload_rejected(self):
        share = c.split_secret(FAKE, coeff=COEFF)[0]
        d = self._export({"ceremony-log.txt": share})
        self.assertTrue(c.scan_export_dir(d))

    def test_seed_phrase_rejected(self):
        d = self._export({"ceremony-log.txt": " ".join(["abandon"] * 12) + "\n"})
        self.assertTrue(c.scan_export_dir(d))

    def test_unexpected_file_rejected(self):
        d = self._export({"identity.txt": "hello\n"})
        self.assertTrue(c.scan_export_dir(d))

    def test_binary_rejected(self):
        d = self._export({"public-key.txt": b"\x00\x01\x02"})
        self.assertTrue(c.scan_export_dir(d))

    def test_symlink_rejected(self):
        d = self._export({"public-key.txt": "age1qqq\n"})
        os.symlink("/etc/hostname", os.path.join(d, "fingerprints.txt"))
        self.assertTrue(c.scan_export_dir(d))

    def test_empty_and_missing_rejected(self):
        self.assertTrue(c.scan_export_dir(tempfile.mkdtemp()))
        self.assertTrue(c.scan_export_dir("/nonexistent-export-dir"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
