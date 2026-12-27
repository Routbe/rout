#!/usr/bin/env python3
"""Supply-chain ratchet: US-dependency register + cargo-vet baseline.

Fails when (a) a pinned image/binary in infra/supply-chain/pins.json
or a GitHub Action in .github/workflows is not classified in
register.json, (b) a Cargo.lock anywhere in the repository is not
registered in vet-baseline.json, (c) a crate appears in a registered
Cargo.lock that is not in the baseline, (d) the baseline lists crates
or lockfiles that no longer exist (baseline must shrink, never rot),
or (e) the tier classification in the baseline differs from the
canonical TIER0_CRATES set below.

Tiered norm (owner decision 2026-12-27, replaces the global
"0 exemptions" goal):
- Tier 0 (crypto primitives/protocols, parsers/wire formats/TLS,
  syscalls/sandboxing): 0 unaudited exemptions before the component
  carrying the crate is activated/deployed. Every Tier 0 crate
  version needs a trusted crypto-safe/safe-to-deploy audit import or
  an own written audit in supply-chain/audits.toml. The counts this
  checker prints are named debt until then, not approval; adding a
  Tier 0 crate requires the audit first plus explicit owner akkoord.
- Tier 1 (all other transitive/build crates): strict monotone
  ratchet. The registered set may never grow without explicit owner
  akkoord in the PR that grows it, and cargo-deny
  (licenses/bans/sources/advisories, no silent ignores) must pass
  for the crate before merge/activation.

Exemptions are unaudited debt, explicitly not approval; human audits
land in supply-chain/audits.toml and remove entries here.
First-party rout-* crates are registered for exactness and are not
exemptions.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FAIL = []

# Canonical Tier 0 set. Reclassifying a crate is a reviewed change
# to this set (with the baseline regenerated in the same PR), never
# a baseline-only edit: the checker recomputes every lockfile's
# tier partition from this set and fails on any mismatch.
TIER0_CRATES = {
    "aead",
    "aes",
    "aes-gcm",
    "aes-gcm-siv",
    "argon2",
    "base16ct",
    "base64",
    "base64ct",
    "blake2",
    "blake3",
    "blind-rsa-signatures",
    "bls12_381",
    "byteorder",
    "cfg_aliases",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "cmov",
    "cms",
    "cobs",
    "const-oid",
    "constant_time_eq",
    "core_detect",
    "cpubits",
    "cpufeatures",
    "cranelift-assembler-x64",
    "cranelift-assembler-x64-meta",
    "cranelift-bforest",
    "cranelift-bitset",
    "cranelift-codegen",
    "cranelift-codegen-meta",
    "cranelift-codegen-shared",
    "cranelift-control",
    "cranelift-entity",
    "cranelift-frontend",
    "cranelift-isle",
    "cranelift-native",
    "cranelift-srcgen",
    "crypto-bigint",
    "crypto-common",
    "crypto-primes",
    "ct-codecs",
    "ctr",
    "ctutils",
    "curve25519-dalek",
    "curve25519-dalek-derive",
    "der",
    "der_derive",
    "digest",
    "ecdsa",
    "ed25519",
    "ed25519-dalek",
    "elliptic-curve",
    "elliptic-curve-tools",
    "enumflags2",
    "enumflags2_derive",
    "errno",
    "ff",
    "fiat-crypto",
    "fips204",
    "getrandom",
    "ghash",
    "group",
    "hash2curve",
    "hash32",
    "hex",
    "hkdf",
    "hmac",
    "hmac-sha256",
    "hmac-sha512",
    "http",
    "itoa",
    "keccak",
    "kem",
    "landlock",
    "leb128fmt",
    "libc",
    "libfuzzer-sys",
    "linux-raw-sys",
    "mach2",
    "memchr",
    "memfd",
    "memoffset",
    "ml-dsa",
    "ml-kem",
    "module-lattice",
    "nix",
    "nom",
    "object",
    "opaque-ke",
    "p256",
    "p384",
    "pairing",
    "pem-rfc7468",
    "pkcs1",
    "pkcs8",
    "poly1305",
    "polyval",
    "postcard",
    "ppv-lite86",
    "prctl",
    "primefield",
    "primeorder",
    "privacypass",
    "pulley-interpreter",
    "pulley-macros",
    "r-efi",
    "rand",
    "rand_chacha",
    "rand_core",
    "rand_xorshift",
    "regalloc2",
    "regex-syntax",
    "region",
    "rfc6979",
    "ring",
    "rsa",
    "rustix",
    "rustls",
    "rustls-pki-types",
    "rustls-webpki",
    "ryu",
    "sec1",
    "seccompiler",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "serdect",
    "sha2",
    "sha3",
    "shake",
    "signature",
    "spki",
    "sponge-cursor",
    "subtle",
    "target-lexicon",
    "tls_codec",
    "tls_codec_derive",
    "tokio",
    "universal-hash",
    "untrusted",
    "voprf",
    "voprf-ng",
    "vsss-rs",
    "wasi",
    "wasm-encoder",
    "wasmparser",
    "wasmprinter",
    "wasmtime",
    "wasmtime-environ",
    "wasmtime-internal-component-util",
    "wasmtime-internal-core",
    "wasmtime-internal-cranelift",
    "wasmtime-internal-fiber",
    "wasmtime-internal-jit-debug",
    "wasmtime-internal-jit-icache-coherence",
    "wasmtime-internal-unwinder",
    "wasmtime-internal-versioned-export-macros",
    "wast",
    "wat",
    "webpki-roots",
    "winapi-util",
    "windows-link",
    "windows-sys",
    "windows-targets",
    "windows_aarch64_gnullvm",
    "windows_aarch64_msvc",
    "windows_i686_gnu",
    "windows_i686_gnullvm",
    "windows_i686_msvc",
    "windows_x86_64_gnu",
    "windows_x86_64_gnullvm",
    "windows_x86_64_msvc",
    "wnaf",
    "x25519-dalek",
    "x509-cert",
    "zeroize",
    "zeroize_derive",
    "zmij",
}

FIRST_PARTY = {"parser-sandbox"}


def is_first_party(name):
    return name in FIRST_PARTY or name.startswith("rout-")


def fail(msg):
    FAIL.append(msg)
    print("FAIL", msg)


def discover_lockfiles():
    found = []
    for path in ROOT.rglob("Cargo.lock"):
        rel = path.relative_to(ROOT)
        if any(part in (".git", "node_modules", "target")
               for part in rel.parts):
            continue
        found.append(rel.as_posix())
    return sorted(found)


def main():
    register = json.loads((ROOT / "infra/apex-wave2/supply/register.json").read_text())
    pins = json.loads((ROOT / "infra/supply-chain/pins.json").read_text())
    for img in pins.get("images", []):
        if img["name"] not in register["images"]:
            fail("unregistered pinned image: %s" % img["name"])
        if "@sha256:" not in img.get("reference", ""):
            fail("pinned image without digest: %s" % img["name"])
    for b in pins.get("binaries", []):
        if b["name"] not in register["binaries"]:
            fail("unregistered pinned binary: %s" % b["name"])
        if not (b.get("sha256") or b.get("sha512")):
            fail("pinned binary without hash: %s" % b["name"])
    actions = set()
    for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
        for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})",
                             wf.read_text()):
            actions.add(m.group(1))
        for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(?! [0-9a-f]{40})(\S+)",
                             wf.read_text()):
            if not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                fail("action not SHA-pinned: %s@%s in %s"
                     % (m.group(1), m.group(2), wf.name))
    for a in sorted(actions):
        if a not in register["github_actions"]:
            fail("unregistered GitHub Action: %s" % a)
    baseline = json.loads(
        (ROOT / "infra/apex-wave2/supply/vet-baseline.json").read_text())
    if baseline.get("schema") != 2:
        fail("vet-baseline schema must be 2 (tiered norm)")
    norm = baseline.get("norm", {})
    for tier in ("tier0", "tier1"):
        if not norm.get(tier, {}).get("rule"):
            fail("vet-baseline norm.%s.rule missing" % tier)
    registered = sorted(baseline.get("lockfiles", {}))
    discovered = discover_lockfiles()
    for lock in sorted(set(discovered) - set(registered)):
        fail("unregistered lockfile: %s (register it in "
             "vet-baseline.json; invisible lockfiles are a failure)"
             % lock)
    for lock in sorted(set(registered) - set(discovered)):
        fail("baseline lockfile missing: %s" % lock)
    total = tier0_total = tier1_total = 0
    for lock in registered:
        entry = baseline["lockfiles"][lock]
        path = ROOT / lock
        if not path.exists():
            continue
        crates = sorted(set(re.findall(
            r'\[\[package\]\]\nname = "([^"]+)"', path.read_text())))
        total += len(crates)
        new = sorted(set(crates) - set(entry["crates"]))
        gone = sorted(set(entry["crates"]) - set(crates))
        if new:
            fail("unaudited new crates in %s: %s (Tier 0 needs an "
                 "audit first; any growth needs explicit owner "
                 "akkoord and a baseline update in the same PR)"
                 % (lock, ", ".join(new)))
        if gone:
            fail("stale baseline entries for %s: %s (shrink vet-baseline.json)"
                 % (lock, ", ".join(gone)))
        if entry.get("crate_count") != len(entry["crates"]):
            fail("crate_count mismatch for %s" % lock)
        first_party = [c for c in crates if is_first_party(c)]
        tier0 = [c for c in crates
                 if c in TIER0_CRATES and not is_first_party(c)]
        tier1 = [c for c in crates
                 if c not in TIER0_CRATES and not is_first_party(c)]
        tier0_total += len(tier0)
        tier1_total += len(tier1)
        if entry.get("first_party") != first_party:
            fail("first_party mismatch for %s" % lock)
        if entry.get("tier0_crates") != tier0 or \
                entry.get("tier0_count") != len(tier0):
            fail("tier0 classification mismatch for %s (canonical "
                 "set is TIER0_CRATES in check.py)" % lock)
        if entry.get("tier1_crates") != tier1 or \
                entry.get("tier1_count") != len(tier1):
            fail("tier1 classification mismatch for %s" % lock)
        print(json.dumps({"lockfile": lock, "crates": len(crates),
                          "tier0_unaudited_debt": len(tier0),
                          "tier1_ratchet": len(tier1),
                          "first_party": len(first_party)}))
    us = sum(1 for v in register["images"].values()
             if v["jurisdiction"].startswith("US"))
    print(json.dumps({"pinned_images": len(pins.get("images", [])),
                      "us_images": us,
                      "pinned_binaries": len(pins.get("binaries", [])),
                      "github_actions": len(actions),
                      "registered_lockfiles": len(registered),
                      "discovered_lockfiles": len(discovered),
                      "total_crates_all_lockfiles": total,
                      "tier0_unaudited_debt_total": tier0_total,
                      "tier1_ratchet_total": tier1_total}))
    if FAIL:
        print("SUPPLY_RATCHET_FAIL", len(FAIL))
        return 1
    print("SUPPLY_RATCHET_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
