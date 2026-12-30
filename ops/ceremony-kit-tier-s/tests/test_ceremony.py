#!/usr/bin/env python3
"""Ceremony kit tests. Fake keys/secrets only."""
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import shamir_py as sp
import verify_iso as vi


class ShamirTest(unittest.TestCase):
    def test_gf_known_products(self):
        self.assertEqual(sp.gf_mul(0x57, 0x83), 0xC1)
        self.assertEqual(sp.gf_mul(0x57, 0x13), 0xFE)
        for a in range(1, 256):
            self.assertEqual(sp.gf_mul(a, sp.gf_inv(a)), 1)

    def test_edge_secrets(self):
        for secret in [b"\x00", b"\xff", b"\x00\xff" * 16, bytes(range(256))]:
            shares = sp.split(secret, 3, 5, bytes((i * 7) % 256 for i in range(2 * len(secret))))
            self.assertEqual(sp.combine(shares[:3], 3), secret)
            self.assertEqual(sp.combine(shares, 3), secret)

    def test_negatives(self):
        shares = sp.split(b"\x42" * 16, 3, 5, bytes(32))
        with self.assertRaises(sp.ShamirError):
            sp.combine(shares[:2], 3)
        with self.assertRaises(sp.ShamirError):
            sp.combine([shares[0]] * 3, 3)
        bad = shares[:4] + [(5, bytes([shares[4][1][0] ^ 1]) + shares[4][1][1:])]
        with self.assertRaises(sp.ShamirError):
            sp.combine(bad, 3)

    def test_encoding_roundtrip_and_typo(self):
        shares = sp.split(b"\x42" * 32, 3, 5, bytes(range(64)))
        for x, y in shares:
            text = sp.encode_share(x, y, 3, 5)
            self.assertEqual(sp.decode_share(text), (x, y, 3, 5))
            self.assertEqual(sp.decode_share(text.lower()), (x, y, 3, 5))
            typo = text[:-1] + ("0" if text[-1] != "0" else "1")
            with self.assertRaises(sp.ShamirError):
                sp.decode_share(typo)

    def test_commitments_offline(self):
        shares = sp.split(b"\x11" * 32, 2, 3, bytes(range(32)))
        salts = [bytes([i]) * 16 for i in range(3)]
        commitments = [sp.share_commitment(x, y, 2, 3, s)
                       for (x, y), s in zip(shares, salts)]
        root = sp.merkle_root(commitments)
        for i, ((x, y), s) in enumerate(zip(shares, salts)):
            proof = sp.merkle_proof(commitments, i)
            self.assertTrue(sp.verify_share_offline(x, y, 2, 3, s, proof, root))
            self.assertFalse(sp.verify_share_offline(
                x, bytes([y[0] ^ 1]) + y[1:], 2, 3, s, proof, root))
            self.assertFalse(sp.verify_share_offline(
                x, y, 2, 3, bytes([99]) * 16, proof, root))


def _gpg(homedir, *args, inp=None):
    env = dict(os.environ, GNUPGHOME=str(homedir), LC_ALL="C")
    return subprocess.run(["gpg", "--batch", "--yes", "--homedir", str(homedir),
                           *args], capture_output=True, text=True,
                          env=env, input=inp, timeout=120)


class IsoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.homedir = self.root / "gnupg"
        self.homedir.mkdir(mode=0o700)
        # Fake throwaway signing key, no passphrase, test only.
        gen = _gpg(self.homedir, "--pinentry-mode", "loopback",
                   "--passphrase", "", "--quick-gen-key",
                   "ROUT Ceremony FAKE <fake@example.invalid>",
                   "ed25519", "sign", "never")
        self.assertEqual(gen.returncode, 0, gen.stderr)
        listing = _gpg(self.homedir, "--with-colons", "--with-fingerprint",
                       "--list-keys")
        self.fpr = [l.split(":")[9] for l in listing.stdout.splitlines()
                    if l.startswith("fpr:")][0]
        self.key = self.root / "pinned.asc"
        export = _gpg(self.homedir, "--armor", "--export", self.fpr)
        self.key.write_text(export.stdout)
        self.iso = self.root / "live.iso"
        self.iso.write_bytes(b"FAKE-LIVE-ISO" * 1024)
        self.sha = self.root / "live.iso.sha256"
        digest = hashlib.sha256(self.iso.read_bytes()).hexdigest()
        self.sha.write_text(f"{digest}  live.iso\n")
        self.sig = self.root / "live.iso.sig"
        sign = _gpg(self.homedir, "--pinentry-mode", "loopback",
                    "--passphrase", "", "--detach-sign",
                    "--output", str(self.sig), str(self.iso))
        self.assertEqual(sign.returncode, 0, sign.stderr)

    def tearDown(self):
        self.tmp.cleanup()

    def verify(self, fpr=None):
        return vi.verify_iso(self.iso, self.sha, self.sig, self.key,
                             fpr or self.fpr)

    def test_valid_passes(self):
        result = self.verify()
        self.assertEqual(result["verdict"], "PASS", result)

    def test_tampered_iso_fails(self):
        self.iso.write_bytes(b"EVIL" + self.iso.read_bytes()[4:])
        self.assertEqual(self.verify()["verdict"], "FAIL")

    def test_wrong_pinned_fingerprint_fails(self):
        self.assertEqual(self.verify("A" * 40)["verdict"], "FAIL")

    def test_sha_filename_mismatch_fails(self):
        digest = hashlib.sha256(self.iso.read_bytes()).hexdigest()
        self.sha.write_text(f"{digest}  other.iso\n")
        self.assertEqual(self.verify()["verdict"], "FAIL")

    def test_missing_sig_fails(self):
        self.sig.unlink()
        self.assertEqual(self.verify()["verdict"], "FAIL")

    def test_symlink_iso_refused(self):
        link = self.root / "link.iso"
        link.symlink_to(self.iso)
        result = vi.verify_iso(link, self.sha, self.sig, self.key, self.fpr)
        self.assertEqual(result["verdict"], "FAIL")


class TreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name) / "usb"
        (self.root / "EFI/BOOT").mkdir(parents=True)
        (self.root / "EFI/BOOT/BOOTX64.EFI").write_bytes(b"fake-efi")
        (self.root / "live.iso").write_bytes(b"fake-iso")
        self.manifest = pathlib.Path(self.tmp.name) / "manifest.sha256"
        self.manifest.write_text(vi.make_manifest(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_tree_passes(self):
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "PASS")

    def test_extra_file_fails(self):
        (self.root / "evil.sh").write_bytes(b"evil")
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "FAIL")

    def test_tampered_file_fails(self):
        (self.root / "live.iso").write_bytes(b"tampered")
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "FAIL")

    def test_symlink_fails(self):
        (self.root / "link").symlink_to(self.root / "live.iso")
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "FAIL")

    def test_unsorted_manifest_fails(self):
        lines = self.manifest.read_text().splitlines()
        self.manifest.write_text("\n".join(reversed(lines)) + "\n")
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "FAIL")

    def test_traversal_manifest_fails(self):
        digest = "0" * 64
        self.manifest.write_text(f"{digest}  ../escape\n")
        self.assertEqual(vi.verify_tree(self.root, self.manifest)["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
