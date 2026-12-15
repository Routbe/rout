"""Supply-chain gate proofs: exact linux/amd64 digests, no floating
tags, mirrored-registry/cosign/SBOM refusal, pre-apply gate wiring.

Static and offline: the mirror itself is an activation step, so these
tests prove the gate refuses without it instead of pretending a
registry exists.
"""

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
SCRIPT = ROOT / "scripts" / "supply-chain-check.py"

spec = importlib.util.spec_from_file_location("supply_chain_check", SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def run_gate(*args, env_extra=None):
    env = dict(os.environ)
    env.pop("ROUT_MIRROR_REGISTRY", None)
    env.pop("ROUT_COSIGN_CERT_IDENTITY", None)
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True, text=True, env=env, timeout=60)


class PinsTest(unittest.TestCase):
    def setUp(self):
        self.pins = check.load_pins()

    def test_target_is_exactly_linux_amd64_swiss_nodes(self):
        target = self.pins["target"]
        self.assertEqual(target["platform"], "linux/amd64")
        self.assertEqual(target["arch"], "amd64")
        self.assertEqual(target["uname_machine"], "x86_64")
        self.assertEqual(target["region"], "dc4-a")
        self.assertEqual(target["node_image"]["arch"], "amd64")

    def test_every_image_is_amd64_manifest_not_index_or_tag(self):
        for image in self.pins["images"]:
            self.assertEqual(image["platform"], "linux/amd64", image["name"])
            self.assertNotIn(image["tag"], check.FLOATING_TAGS, image["name"])
            self.assertRegex(image["digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertNotEqual(image["digest"], image["index_digest"],
                                image["name"])
            self.assertTrue(image["reference"].endswith("@" + image["digest"]))

    def test_static_gate_passes_on_the_repo(self):
        self.assertEqual(check.static_failures(self.pins), [])
        result = run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_index_digest_pin_is_refused(self):
        pins = copy.deepcopy(self.pins)
        pins["images"][0]["digest"] = pins["images"][0]["index_digest"]
        pins["images"][0]["reference"] = (
            f"{pins['images'][0]['repository']}:{pins['images'][0]['tag']}"
            f"@{pins['images'][0]['digest']}")
        failures = check.static_failures(pins)
        self.assertTrue(any("multi-arch index" in f for f in failures), failures)

    def test_floating_tag_and_wrong_arch_are_refused(self):
        pins = copy.deepcopy(self.pins)
        pins["images"][0]["tag"] = "latest"
        pins["target"]["platform"] = "linux/arm64"
        failures = check.static_failures(pins)
        self.assertTrue(any("floating tag" in f for f in failures), failures)
        self.assertTrue(any("linux/amd64" in f for f in failures), failures)

    def test_binaries_are_linux_amd64_with_checksums(self):
        names = {b["name"] for b in self.pins["binaries"]}
        self.assertEqual(names, {"tofu", "tflint", "caddy", "cosign"})
        for binary in self.pins["binaries"]:
            self.assertEqual(binary["platform"], "linux/amd64")
            self.assertIn("amd64", binary["artifact"])


class MirrorGateTest(unittest.TestCase):
    def test_mirror_gate_refuses_without_registry(self):
        result = run_gate("--require-mirror")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ROUT_MIRROR_REGISTRY", result.stdout)

    def test_mirror_gate_refuses_without_identity(self):
        result = run_gate("--require-mirror",
                          env_extra={"ROUT_MIRROR_REGISTRY": "mirror.invalid"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ROUT_COSIGN_CERT_IDENTITY", result.stdout)


class SbomGateTest(unittest.TestCase):
    def test_empty_or_missing_sbom_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp, "sbom.json")
            empty.write_text(json.dumps(
                {"bomFormat": "CycloneDX", "components": []}))
            self.assertTrue(check.sbom_failures([str(empty)]))
            self.assertTrue(check.sbom_failures([str(Path(tmp, "nope.json"))]))
            good = Path(tmp, "good.json")
            good.write_text(json.dumps(
                {"bomFormat": "CycloneDX", "components": [{"name": "bun"}]}))
            self.assertEqual(check.sbom_failures([str(good)]), [])


class PreApplyGateTest(unittest.TestCase):
    def test_gate_is_fail_closed_and_never_applies(self):
        script = (ROOT / "scripts" / "pre-apply-gate.sh").read_text()
        for needle in ("set -euo pipefail", "tofu fmt -check",
                       "tofu init -backend=false", "tofu validate -json",
                       "tofu providers schema -json", "tofu test",
                       "tflint --recursive --minimum-failure-severity=warning",
                       "checkov", "supply-chain-check.py",
                       "refusing to skip"):
            self.assertIn(needle, script)
        executable = "\n".join(
            line for line in script.splitlines()
            if not line.lstrip().startswith("#"))
        for forbidden in ("tofu apply", "tofu plan", "tofu destroy"):
            self.assertNotIn(forbidden, executable)

    def test_gate_refuses_when_a_tool_is_missing(self):
        env = dict(os.environ, PATH="/nonexistent")
        result = subprocess.run(
            ["/bin/bash", str(ROOT / "scripts" / "pre-apply-gate.sh")],
            capture_output=True, text=True, env=env, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to skip", result.stderr)

    def test_infra_ci_runs_the_gate_script(self):
        infra_yml = (REPO / ".github/workflows/infra.yml").read_text()
        self.assertIn("pre-apply-gate.sh", infra_yml)
        self.assertIn("runs-on: ubuntu-24.04", infra_yml)


if __name__ == "__main__":
    unittest.main()
