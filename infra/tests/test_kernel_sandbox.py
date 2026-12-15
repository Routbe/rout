"""Kernel sandbox proofs: dm-verity verifier negatives, Landlock
launcher behaviour on the real kernel, systemd drop-in validity.

These run in CI without cloud contact. The eBPF LSM load itself
needs a staging node (CI kernels do not run bpf in the LSM list);
CI compiles the object in the kernel-sandbox workflow instead.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KS = ROOT / "host" / "kernel-sandbox"
HASH = "a" * 64


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)


class VerityFixtureTest(unittest.TestCase):
    def fixture(self, cmdline, mounts="/dev/mapper/root / ext4 ro,relatime 0 0\n"):
        tmp = tempfile.mkdtemp()
        Path(tmp, "proc").mkdir()
        Path(tmp, "proc", "mounts").write_text(mounts)
        Path(tmp, "proc", "cmdline").write_text(cmdline + "\n")
        Path(tmp, "dm-targets").write_text("verity 0 1000\n")
        return tmp

    def verify(self, tmp, expected=None):
        env = dict(os.environ, ROUT_VERITY_FIXTURE_DIR=tmp)
        if expected:
            env["EXPECTED_ROOT_HASH"] = expected
        return run(["bash", str(ROOT / "host/dm-verity/verify-verity.sh")], env=env)

    def good_cmdline(self):
        return (
            "ro systemd.verity_root_data=/dev/disk/by-partlabel/root "
            f"systemd.verity_root_hash={HASH} "
            "systemd.verity_root_options=panic-on-corruption"
        )

    def test_good_fixture_passes(self):
        result = self.verify(self.fixture(self.good_cmdline()), HASH)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_panic_on_corruption_fails(self):
        cmdline = self.good_cmdline().replace(
            " systemd.verity_root_options=panic-on-corruption", ""
        )
        result = self.verify(self.fixture(cmdline))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("panic-on-corruption", result.stderr)

    def test_rw_root_and_ignore_corruption_fail(self):
        for cmdline in (
            self.good_cmdline().replace("ro ", "rw ", 1),
            self.good_cmdline() + " systemd.verity_root_options=ignore_corruption",
        ):
            result = self.verify(self.fixture(cmdline))
            self.assertNotEqual(result.returncode, 0, cmdline)

    def test_wrong_hash_and_short_hash_fail(self):
        result = self.verify(self.fixture(self.good_cmdline()), "b" * 64)
        self.assertNotEqual(result.returncode, 0)
        short = self.good_cmdline().replace(HASH, "abcd")
        result = self.verify(self.fixture(short))
        self.assertNotEqual(result.returncode, 0)

    def test_writable_root_mount_fails(self):
        tmp = self.fixture(
            self.good_cmdline(),
            mounts="/dev/mapper/root / ext4 rw,relatime 0 0\n",
        )
        self.assertNotEqual(self.verify(tmp).returncode, 0)


class LandlockExecTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.tmp = tempfile.mkdtemp()
        cls.binary = str(Path(cls.tmp, "landlock-exec"))
        result = run(
            [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", cls.binary,
             str(KS / "landlock/landlock-exec.c")]
        )
        assert result.returncode == 0, result.stderr
        cls.allowed = Path(cls.tmp, "allowed")
        cls.allowed.mkdir()
        (cls.allowed / "a.txt").write_text("hello\n")

    def landlock(self, *args):
        return run([self.binary, *args])

    def test_allowed_read_and_denied_escape(self):
        cat = shutil.which("cat")
        ok = self.landlock(
            "--exec", "/usr", "--ro", str(self.allowed), "--", cat,
            str(self.allowed / "a.txt"),
        )
        if ok.returncode == 111:
            # Kernel without Landlock: the launcher must refuse,
            # never run unconfined. That is the fail-closed proof.
            self.assertIn("refusing", ok.stderr + "Landlock not available")
            return
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout, "hello\n")
        denied = self.landlock("--exec", "/usr", "--", cat, "/etc/hostname")
        self.assertNotEqual(denied.returncode, 0)
        touch = shutil.which("touch")
        write_ro = self.landlock(
            "--exec", "/usr", "--ro", str(self.allowed), "--", touch,
            str(self.allowed / "b.txt"),
        )
        self.assertNotEqual(write_ro.returncode, 0)
        self.assertFalse((self.allowed / "b.txt").exists())

    def test_missing_path_refuses(self):
        result = self.landlock(
            "--ro", "/nonexistent-rout-path", "--", "/bin/true"
        )
        self.assertEqual(result.returncode, 111)


class SystemdDropInTest(unittest.TestCase):
    def test_policy_services_all_have_drop_ins(self):
        policy = json.loads((KS / "policy.json").read_text())["services"]
        # Subset, not an exact count: PR #124 adds envoy and this
        # PR adds openbao/stalwart to the same policy.json; the
        # merged tree must have all three (11 services) without
        # either PR's count assertion breaking the other.
        self.assertTrue({"openbao", "stalwart"} <= set(policy))
        self.assertGreaterEqual(len(policy), 10)
        for service in policy:
            self.assertTrue(
                (KS / "systemd" / f"{service}.50-kernel-sandbox.conf").exists(),
                service,
            )

    def test_drop_ins_verify_with_systemd_analyze(self):
        analyze = shutil.which("systemd-analyze")
        if not analyze:
            self.skipTest("systemd-analyze not available")
        policy = json.loads((KS / "policy.json").read_text())["services"]
        with tempfile.TemporaryDirectory() as tmp:
            for service in policy:
                dropin = (KS / "systemd" / f"{service}.50-kernel-sandbox.conf").read_text()
                # Merge into a minimal unit: drop-in directives live
                # under [Service] already; add ExecStart after it.
                unit = dropin.replace(
                    "[Service]\n", "[Service]\nExecStart=/bin/true\n", 1
                )
                path = Path(tmp, f"{service}.service")
                path.write_text("[Unit]\nDescription=test\n" + unit)
                result = run([analyze, "verify", str(path)])
                self.assertEqual(
                    result.returncode, 0, f"{service}: {result.stderr}"
                )


if __name__ == "__main__":
    unittest.main()
