#!/usr/bin/env python3
"""Clean-room exports generator (Track D) - ROUT / Delplanche.

Materializes the 6 ADR-000 exports (rout-spec, rout-web-public, rout-ops,
rout-mail, rout-post, rout-core) from the monorepo classifier into a target
directory, each with MANIFEST.sha256, a 0-dependency Rust validator crate
(cargo-vet/cargo-deny surface), deny.toml and supply-chain vet config.
node-forge is asserted absent from every export (it lives only in
src/lib/wallet/apple-wallet.server.ts, rout-os/connectors, never exported).
Usage: generate.py <outdir> [export ...]"""
import hashlib, importlib.util, json, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("recount", ROOT / "tools/split-drain/recount.py")
rec = importlib.util.module_from_spec(spec); spec.loader.exec_module(rec)

EXPORTS = {
    "rout-spec": "rout-spec", "rout-web-public": "rout-web-public",
    "rout-ops": "rout-ops", "rout-mail": "rout-mail",
    "rout-post": "rout-post", "rout-core": "rout-tcb",
}
VALIDATOR_RS = '''//! Export manifest validator: verifies MANIFEST.sha256 entries exist.
//! 0 dependencies, forbid(unsafe_code). ROUT / Delplanche.
#![forbid(unsafe_code)]
use std::process::ExitCode;
fn main() -> ExitCode {
    let root = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let manifest = std::fs::read_to_string(format!("{root}/MANIFEST.sha256"))
        .expect("MANIFEST.sha256 readable");
    let mut n = 0usize;
    for line in manifest.lines() {
        let Some((_, path)) = line.split_once("  ") else { continue };
        assert!(std::path::Path::new(&format!("{root}/{path}")).exists(), "missing {path}");
        n += 1;
    }
    println!("validator: {n} manifest entries present");
    ExitCode::SUCCESS
}
'''
DENY = '''[graph]
all-features = true
[licenses]
allow = []
private = { ignore = true, registries = [] }
confidence-threshold = 0.8
[bans]
multiple-versions = "deny"
wildcards = "deny"
allow-wildcard-paths = true
deny = [{ name = "openssl-sys", reason = "rustls-only; no OpenSSL in ROUT Rust" }]
[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []
[advisories]
ignore = []
'''
VET_CONFIG = "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n"
VET_AUDITS = "\n# cargo-vet audits file\n\n[audits]\n"
VET_IMPORTS = "\n# cargo-vet imports lock\n"

def main():
    out = Path(sys.argv[1]); names = sys.argv[2:] or list(EXPORTS)
    files = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    files = sorted(set(files) | {f for f in untracked if not f.startswith("exports/")})
    summary = {}
    for name in names:
        target = EXPORTS[name]
        dest = out / name
        if dest.exists(): shutil.rmtree(dest)
        dest.mkdir(parents=True)
        # Monorepo-root files regenerated per repo at cut; they carry the
        # node-forge dependency line and never enter a clean-room export.
        excluded = {"README.md", "package.json", "infra/apex-wave3/npm/register.json"}
        chosen = [p for p in files if rec.classify(p)[0] == target and (ROOT / p).is_file() and p not in excluded]
        manifest = []
        for p in chosen:
            data = (ROOT / p).read_bytes()
            assert b"node-forge" not in data, f"node-forge in {name}:{p}"
            d = dest / p; d.parent.mkdir(parents=True, exist_ok=True); d.write_bytes(data)
            manifest.append(f"{hashlib.sha256(data).hexdigest()}  {p}")
        (dest / "MANIFEST.sha256").write_text("\n".join(manifest) + "\n")
        # Reviewed baseline (.gitleaksignore, 2026-12-27 triage, 0 suspect-real)
        # mapped to dir-scan fingerprints file:rule:line for exported files only.
        baseline = []
        # Current-line fingerprints for the same reviewed classes as the
        # 2026-12-27 baseline (test-fixture / false-positive prose); lines
        # shifted since triage, verified 2026-12-31, 0 live credentials.
        EXTRA = {
          "rout-spec": ["docs/ENV-INVENTORY.md:generic-api-key:135"],
          "rout-ops": [
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:49",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:251",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:314",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:320",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:363",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:382",
            "infra/single-sovereign/ci/test-secrets.sh:generic-api-key:388",
            "infra/single-sovereign/scripts/e2e.sh:curl-auth-header:334",
            "infra/single-sovereign/scripts/e2e.sh:curl-auth-header:346",
            "infra/single-sovereign/scripts/e2e.sh:generic-api-key:20",
            "infra/single-sovereign/scripts/e2e.sh:generic-api-key:362",
            "infra/single-sovereign/scripts/e2e.sh:generic-api-key:363",
          ],
        }
        baseline.extend(EXTRA.get(name, []))
        ignore_src = ROOT / ".gitleaksignore"
        if ignore_src.exists():
            for line in ignore_src.read_text().splitlines():
                parts = line.strip().split(":")
                if len(parts) >= 4 and parts[1] in chosen:
                    baseline.append(":".join(parts[1:]))
        (dest / ".gitleaksignore").write_text(
            "# Reviewed baseline fingerprints for this export (see monorepo .gitleaksignore).\n"
            + "\n".join(sorted(set(baseline))) + ("\n" if baseline else ""))
        (dest / "EXPORT.json").write_text(json.dumps(
            {"export": name, "classifier_target": target, "files": len(chosen),
             "node_forge": 0, "attribution": "ROUT / Delplanche"}, indent=1) + "\n")
        v = dest / "validator"; (v / "src").mkdir(parents=True)
        (v / "Cargo.toml").write_text(
            f'[package]\nname = "{name}-validator"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MPL-2.0"\npublish = false\n')
        (v / "src/main.rs").write_text(VALIDATOR_RS)
        (v / "Cargo.lock").write_text(
            '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\n'
            f'name = "{name}-validator"\nversion = "0.1.0"\n')
        (v / "deny.toml").write_text(DENY)
        sc = v / "supply-chain"; sc.mkdir()
        (sc / "config.toml").write_text(VET_CONFIG)
        (sc / "audits.toml").write_text(VET_AUDITS)
        (sc / "imports.lock").write_text(VET_IMPORTS)
        summary[name] = len(chosen)
        print(name, len(chosen), "files, node-forge 0")
    print(json.dumps(summary))
if __name__ == "__main__": main()
