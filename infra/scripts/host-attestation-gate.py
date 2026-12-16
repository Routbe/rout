#!/usr/bin/env python3
"""Host hardware-attestation gate (hw_attestation_mode).

Reads the rendered /etc/rout/exit-f.env and refuses to let a node
serve when its attestation contract is unmet:

- staging + none-staging-only: pass, loudly labelled staging-only,
- production + none-staging-only: refuse (also rejected in OpenTofu;
  this is the runtime second wall if a node is mislabelled),
- vtpm2-quote / sev-snp: a fresh quote/report file must exist and
  the operator-provided verifier command
  (ROUT_ATTESTATION_VERIFIER, from the signed bundle) must exit 0.
  No verifier configured means refuse, never skip: this script
  checks presence and freshness, the verifier checks cryptography,
  and neither half may silently stand in for the other.

Which mode dc4-a supports is a ticket question; this gate encodes
the contract for each answer without assuming one.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

MAX_QUOTE_AGE_SECONDS = 3600


class AttestationRefused(Exception):
    pass


def parse_env(text: str) -> dict[str, str]:
    env = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def check(env: dict[str, str], environment: str, quote_file: Path,
          verifier: str, now: float | None = None) -> str:
    now = time.time() if now is None else now
    mode = env.get("HW_ATTESTATION_MODE", "")
    if mode == "none-staging-only":
        if environment == "production":
            raise AttestationRefused(
                "production node with hw_attestation_mode=none-staging-only; "
                "refusing to serve unattested")
        return "staging-only (no hardware attestation; never production)"
    if mode not in ("vtpm2-quote", "sev-snp"):
        raise AttestationRefused(
            f"unknown hw_attestation_mode {mode!r}; refusing to guess")
    if not quote_file.exists() or quote_file.stat().st_size == 0:
        raise AttestationRefused(
            f"{mode} quote/report {quote_file} missing or empty")
    age = now - quote_file.stat().st_mtime
    if age > MAX_QUOTE_AGE_SECONDS:
        raise AttestationRefused(
            f"{mode} quote is {int(age)}s old; stale attestation refused")
    if not verifier:
        raise AttestationRefused(
            "ROUT_ATTESTATION_VERIFIER unset; presence is not verification")
    result = subprocess.run(
        [verifier, mode, str(quote_file)],
        capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise AttestationRefused(
            f"attestation verifier refused {mode} quote: "
            f"{(result.stderr or result.stdout).strip()[:200]}")
    return f"{mode} quote fresh and verifier-approved"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", default="/etc/rout/exit-f.env")
    parser.add_argument("--environment",
                        default=os.environ.get("ROUT_ENVIRONMENT", "production"))
    parser.add_argument("--quote-file",
                        default="/run/rout-secrets/attestation/quote.bin")
    parser.add_argument("--verifier",
                        default=os.environ.get("ROUT_ATTESTATION_VERIFIER", ""))
    args = parser.parse_args()
    env_path = Path(args.env_file)
    if not env_path.exists():
        print(f"FAIL host attestation: {env_path} missing", file=sys.stderr)
        return 1
    try:
        verdict = check(parse_env(env_path.read_text()), args.environment,
                        Path(args.quote_file), args.verifier)
    except AttestationRefused as exc:
        print(f"FAIL host attestation: {exc}", file=sys.stderr)
        return 1
    print(f"host attestation ok: {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
