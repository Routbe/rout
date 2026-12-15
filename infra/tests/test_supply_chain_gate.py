"""Supply-chain hard gates (Jona 2026-12-14).

Exact image/binary digests for the Swiss nodes' architecture
(linux/amd64), mirrored registry + Cosign + SBOM as a hard CI/deploy
gate, and tofu validate+schema/lint as the mandatory pre-apply gate
wherever infra is touched. These tests fail closed if any leg is
removed or downgraded to warning-only.
"""

import json
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def text(path: str) -> str:
    return (ROOT / path).read_text()


class TestSupplyChainGate(unittest.TestCase):
    def test_lock_is_exact_amd64_digests(self) -> None:
        lock = json.loads(text("infra/supply-chain/images.lock.json"))
        self.assertEqual(lock["targetPlatform"], "linux/amd64")
        self.assertTrue(lock["mirroredRegistry"]["required"])
        for img in lock["images"]:
            for key in ("indexDigest", "platformDigest"):
                self.assertRegex(img[key], r"^sha256:[0-9a-f]{64}$", img)
        for binary in lock["binaries"]:
            self.assertEqual(binary["platform"], "linux/amd64", binary)
            digest = binary.get("sha256") or binary.get("sha512") or ""
            self.assertRegex(digest, r"^[0-9a-f]{64}$|^[0-9a-f]{128}$", binary)

    def test_compose_third_party_images_digest_pinned(self) -> None:
        lock = json.loads(text("infra/supply-chain/images.lock.json"))
        # Exact linux/amd64 platform (manifest) digest, not the multi-arch
        # index digest: stronger pin, must match pins.json digest too.
        by_ref = {img["reference"]: img["platformDigest"] for img in lock["images"]}
        compose = text("docker-compose.yml")
        images = re.findall(r"^\s+image:\s+(\S+)$", compose, re.M)
        self.assertEqual(compose.count("platform: linux/amd64"), len(images))
        for image in images:
            if image.endswith(":local"):
                continue  # locally built rout images; release gate covers them
            ref, _, digest = image.partition("@")
            self.assertIn(ref, by_ref, f"unlocked third-party image {image}")
            self.assertEqual(digest, by_ref[ref], f"digest drift for {ref}")
        dockerfile = text("Dockerfile")
        for ref in ("oven/bun:1.3.3", "oven/bun:1.3.3-slim"):
            self.assertIn(f"{ref}@{by_ref[ref]}", dockerfile)

    def test_containers_workflow_hard_gate(self) -> None:
        wf = text(".github/workflows/containers.yml")
        for needle in (
            # No buildx platforms: input (manifest-list/load refusal); arch is
            # enforced by amd64 manifest digests + runner + inspect assert.
            "linux/amd64",
            "docker image inspect",
            "cosign sign-blob",
            "cosign verify-blob",
            "DIGEST MISMATCH",
            "images.lock.json",
            "pins.json",
            "CycloneDX SBOM",
            "COSIGN_SHA256",
            "verify-release-images.sh",
            "--require-mirror",
        ):
            self.assertIn(needle, wf)
        self.assertNotIn("continue-on-error", wf)

    def test_deploy_gate_fails_closed_without_mirror(self) -> None:
        script = ROOT / "infra/scripts/verify-release-images.sh"
        body = script.read_text()
        for needle in ("ROUT_MIRRORED_REGISTRY", "cosign verify",
                       "verify-attestation", "--type cyclonedx", "@sha256:"):
            self.assertIn(needle, body)
        proc = subprocess.run(
            ["bash", str(script), "docker.io/library/caddy@sha256:" + "0" * 64],
            capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin"},
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("mirrored registry is required", proc.stderr)

    def test_tofu_pre_apply_gate(self) -> None:
        # Gate lives in the operator script; CI must run that exact script.
        wf = text(".github/workflows/infra.yml") + text(
            "infra/scripts/pre-apply-gate.sh")
        for needle in (
            "tofu fmt -check",
            "tofu validate",
            "tofu providers schema -json",
            "tflint --recursive --minimum-failure-severity=warning",
            "checkov",
            "pre-apply gate",
        ):
            self.assertIn(needle, wf)
        self.assertNotIn("continue-on-error", wf)
        self.assertIn('"infra/**"', wf)
        self.assertIn("pre-apply-gate.sh", text(".github/workflows/infra.yml"))
        self.assertIn("resource_schemas", wf)


if __name__ == "__main__":
    unittest.main()
