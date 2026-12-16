#!/usr/bin/env python3
"""Supply-chain pin gate for the Swiss (Geneva) nodes. Fail-closed.

Static mode (default, no network): `infra/supply-chain/pins.json` is
the single source of truth for the exact target architecture
(linux/amd64, x86_64) and for every image/binary digest that may run
on or build for those nodes. This script cross-checks the Dockerfiles,
compose file, PG18 workflow and CI tool pins against it and refuses
floating tags, multi-arch index digests in place of the amd64 manifest
digest, and any drift between the pin file and its consumers.

Mirror mode (--require-mirror, deploy/apply path): additionally
requires ROUT_MIRROR_REGISTRY and ROUT_COSIGN_CERT_IDENTITY in the
environment and runs, for every pinned image, `cosign verify` and
`cosign verify-attestation --type cyclonedx` against the mirrored
reference at the exact amd64 digest. Missing registry, identity,
cosign binary, signature or SBOM attestation is a hard failure:
nodes never fall back to Docker Hub or to a tag.

SBOM mode (--sbom FILE, repeatable): the file must be a CycloneDX
JSON document with at least one component; an empty or missing SBOM
fails the containers gate instead of being uploaded as decoration.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PINS_PATH = REPO / "infra" / "supply-chain" / "pins.json"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
FLOATING_TAGS = {"latest", "local", "ci", "main", "stable", "edge"}


def load_pins() -> dict:
    return json.loads(PINS_PATH.read_text())


def read(rel: str) -> str:
    path = REPO / rel
    return path.read_text() if path.exists() else ""


def static_failures(pins: dict) -> list[str]:
    failures: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    target = pins.get("target", {})
    need(target.get("platform") == "linux/amd64",
         "target platform must be exactly linux/amd64")
    need(target.get("arch") == "amd64" and target.get("uname_machine") == "x86_64",
         "target arch must be amd64/x86_64 (Swiss nodes), stated explicitly")
    need(target.get("region") == "dc4-a",
         "target region must stay the verified Geneva region dc4-a")

    images = pins.get("images", [])
    need(len(images) >= 7, "pins.json must pin every node/build image")
    # Exit F required images: named, role-bound, and explicitly
    # unpinned. Static mode records them; mirror mode refuses while
    # any of them lacks a linux/amd64 digest pin, so a node can
    # never pull OpenBao/Envoy/Stalwart/Patroni/etcd on a tag.
    required = pins.get("required_images", [])
    need({entry.get("name") for entry in required} ==
         {"openbao", "envoy", "stalwart", "postgres-patroni", "etcd"},
         "pins.json required_images must name openbao, envoy, stalwart, "
         "postgres-patroni and etcd")
    for entry in required:
        need(entry.get("status") == "REQUIRED" and bool(entry.get("role")),
             f"required image {entry.get('name')} must stay REQUIRED with a role "
             "until it is digest-pinned and mirrored")
    by_name = {}
    for image in images:
        name = image.get("name", "?")
        by_name[name] = image
        need(image.get("platform") == "linux/amd64",
             f"{name}: platform must be linux/amd64")
        need(image.get("tag") not in FLOATING_TAGS and bool(image.get("tag")),
             f"{name}: floating tag {image.get('tag')!r} is forbidden")
        need(bool(DIGEST_RE.match(image.get("digest", ""))),
             f"{name}: digest must be a sha256 manifest digest")
        need(bool(DIGEST_RE.match(image.get("index_digest", ""))),
             f"{name}: index_digest must be recorded for provenance")
        need(image.get("digest") != image.get("index_digest"),
             f"{name}: digest is the multi-arch index, not the linux/amd64 manifest")
        expected = f"{image.get('repository')}:{image.get('tag')}@{image.get('digest')}"
        need(image.get("reference") == expected,
             f"{name}: reference must be {expected}")
        need(bool(image.get("mirror_path")),
             f"{name}: mirror_path missing (mirrored registry is mandatory)")

    # Every consumer must use the exact amd64 reference, with the
    # platform stated, never the tag or the index digest alone.
    consumers = {
        "Dockerfile": ["bun", "bun-slim"],
        "worker/Dockerfile": ["bun-debian"],
        "docker-compose.yml": ["caddy", "postgres-alpine", "valkey"],
        "infra/postgres-ha/ci/Dockerfile": ["postgres"],
        ".github/workflows/pg18-integration.yml": ["postgres-alpine"],
        ".github/workflows/mail-stalwart.yml": ["stalwart", "stalwart-cli"],
    }
    for rel, names in consumers.items():
        text = read(rel)
        need(bool(text), f"{rel} missing")
        for name in names:
            image = by_name.get(name, {})
            need(image.get("reference", "") in text,
                 f"{rel} must pin {name} as {image.get('reference')}")
            need(image.get("index_digest", "x") not in text,
                 f"{rel} uses the multi-arch index digest for {name}")
    for rel in ("Dockerfile", "worker/Dockerfile", "infra/postgres-ha/ci/Dockerfile"):
        # The amd64 manifest digest itself is the architecture pin; a
        # FROM --platform flag on top makes buildx export a manifest
        # list, which the docker exporter refuses with attestations.
        need("linux/amd64" in read(rel),
             f"{rel}: linux/amd64 target must be stated explicitly")
        for line in read(rel).splitlines():
            if line.startswith("FROM ") and " AS " not in line and line.strip() != "FROM dependencies AS builder":
                need("@sha256:" in line,
                     f"{rel}: floating FROM without digest: {line.strip()}")
    compose = read("docker-compose.yml")
    need(compose.count("platform: linux/amd64") >= 5,
         "docker-compose.yml must state platform: linux/amd64 per service")
    for floating in ("caddy:2.10.2-alpine\n", "postgres:18.1-alpine\n",
                     "valkey/valkey:8.1.4-alpine\n"):
        need(floating not in compose,
             f"docker-compose.yml still floats on {floating.strip()}")

    # Node image + flavors: OpenTofu defaults must equal the pins.
    compute_vars = read("infra/opentofu/modules/compute/variables.tf")
    node_image = target.get("node_image", {})
    need(node_image.get("image_id", "") in compute_vars,
         "compute image_id default drifted from pins.json node_image")
    need(node_image.get("arch") == "amd64", "node image arch must be amd64")
    for role, flavor in target.get("flavors", {}).items():
        need(f'"{flavor}"' in compute_vars,
             f"compute {role} flavor {flavor} drifted from pins.json")

    # Binary pins must match the CI installs, linux/amd64 artifacts.
    binaries = {b.get("name"): b for b in pins.get("binaries", [])}
    for name in ("tofu", "tflint", "caddy", "cosign"):
        binary = binaries.get(name, {})
        need(binary.get("platform") == "linux/amd64",
             f"binary {name}: platform must be linux/amd64")
        need("amd64" in binary.get("artifact", ""),
             f"binary {name}: artifact must name amd64 explicitly")
        digest = binary.get("sha256") or binary.get("sha512") or ""
        need(bool(re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{128}", digest)),
             f"binary {name}: checksum missing or malformed")
    infra_yml = read(".github/workflows/infra.yml")
    for env_name, binary_name in (("TOFU", "tofu"), ("TFLINT", "tflint"), ("CADDY", "caddy")):
        binary = binaries.get(binary_name, {})
        need(f'{env_name}_VERSION: "{binary.get("version")}"' in infra_yml,
             f"infra.yml {env_name}_VERSION drifted from pins.json")
        checksum = binary.get("sha256") or binary.get("sha512") or ""
        need(checksum in infra_yml,
             f"infra.yml {env_name} checksum drifted from pins.json")
    containers_yml = read(".github/workflows/containers.yml")
    cosign = binaries.get("cosign", {})
    need(f'COSIGN_VERSION: "{cosign.get("version")}"' in containers_yml,
         "containers.yml COSIGN_VERSION drifted from pins.json")
    need(cosign.get("sha256", "") in containers_yml,
         "containers.yml cosign checksum drifted from pins.json")
    need("built image platform" in containers_yml
         and '[ "$os" = "linux" ] && [ "$arch" = "amd64" ]' in containers_yml,
         "containers.yml must assert the built image is linux/amd64")
    need("anchore/sbom-action@" in containers_yml
         and "format: cyclonedx-json" in containers_yml,
         "containers.yml must generate a CycloneDX SBOM per image")
    need("supply-chain-check.py" in containers_yml,
         "containers.yml must run the supply-chain gate")
    need("cosign verify" in containers_yml or "--require-mirror" in containers_yml,
         "containers.yml must exercise the cosign/mirror gate")
    need("runs-on: ubuntu-24.04" in containers_yml
         and "runs-on: ubuntu-24.04" in infra_yml,
         "infra/containers CI must pin the runner image, not ubuntu-latest")
    need("pre-apply-gate.sh" in infra_yml,
         "infra.yml must run the mandatory pre-apply gate script")
    return failures


def sbom_failures(paths: list[str]) -> list[str]:
    failures = []
    for rel in paths:
        path = Path(rel)
        if not path.exists():
            failures.append(f"SBOM {rel} missing")
            continue
        try:
            doc = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            failures.append(f"SBOM {rel} is not JSON: {exc}")
            continue
        if doc.get("bomFormat") != "CycloneDX":
            failures.append(f"SBOM {rel} is not CycloneDX")
        if not doc.get("components"):
            failures.append(f"SBOM {rel} has no components (empty SBOM)")
    return failures


def mirror_failures(pins: dict) -> list[str]:
    registry = os.environ.get("ROUT_MIRROR_REGISTRY", "").strip().rstrip("/")
    identity = os.environ.get("ROUT_COSIGN_CERT_IDENTITY", "").strip()
    issuer = pins.get("mirror", {}).get(
        "cosign_issuer", "https://token.actions.githubusercontent.com")
    if not registry:
        return ["ROUT_MIRROR_REGISTRY unset: mirrored registry is required, "
                "refusing to fall back to an upstream registry or a tag"]
    if not identity:
        return ["ROUT_COSIGN_CERT_IDENTITY unset: cosign identity is required"]
    cosign = shutil.which("cosign")
    if not cosign:
        return ["cosign binary not found: verification cannot be skipped"]
    failures = []
    pinned_names = {image.get("name") for image in pins.get("images", [])}
    for entry in pins.get("required_images", []):
        if entry.get("name") not in pinned_names:
            failures.append(
                f"required image {entry.get('name')} ({entry.get('role')}) "
                "has no linux/amd64 digest pin yet; refusing deploy/apply "
                "until it is pinned, mirrored, Cosign-signed and "
                "SBOM-attested")
    for image in pins.get("images", []):
        ref = f"{registry}/{image['mirror_path']}@{image['digest']}"
        for args, label in (
            (["verify"], "cosign verify"),
            (["verify-attestation", "--type", "cyclonedx"], "SBOM attestation"),
        ):
            result = subprocess.run(
                [cosign, *args, "--certificate-identity", identity,
                 "--certificate-oidc-issuer", issuer, ref],
                capture_output=True, text=True, timeout=180)
            if result.returncode != 0:
                failures.append(
                    f"{label} failed for mirrored {image['name']} ({ref}): "
                    f"{(result.stderr or result.stdout).strip()[:300]}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-mirror", action="store_true",
                        help="deploy/apply mode: mirrored registry + cosign "
                             "verify + CycloneDX SBOM attestation, fail-closed")
    parser.add_argument("--sbom", action="append", default=[],
                        help="CycloneDX SBOM file that must exist and be non-empty")
    args = parser.parse_args()

    pins = load_pins()
    failures = static_failures(pins)
    failures += sbom_failures(args.sbom)
    if args.require_mirror:
        failures += mirror_failures(pins)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    mode = "static+mirror+cosign+sbom" if args.require_mirror else "static"
    print(f"PASS supply-chain-check ({mode}): linux/amd64 manifest digests, "
          "no floating tags, binary checksums, mirror/cosign/SBOM gate wired")
    return 0


if __name__ == "__main__":
    sys.exit(main())
