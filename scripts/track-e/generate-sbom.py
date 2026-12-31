#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM generation for Track E (ROUT / Delplanche).

Three SBOMs, all deterministic (sorted components, uuid5 serial, no
timestamp): Rust (cargo metadata --locked + Cargo.lock checksums),
WASM (same dependency graph + built .wasm artifact hash), Web (static
files with SHA-256). Fails closed if cargo metadata or the wasm
artifact is missing when --require-wasm is given.
"""
import argparse, hashlib, json, pathlib, subprocess, sys, tomllib, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
CRATE = ROOT / "crates/rout-enclave-leg2"
OUT = ROOT / "docs/track-e-enclave-audit-avif/sbom"

def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def cargo_components():
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=CRATE, text=True))
    lock = tomllib.loads((CRATE / "Cargo.lock").read_text())
    checksums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    comps = []
    for p in sorted(meta["packages"], key=lambda x: (x["name"], x["version"])):
        if p["name"] == "rout-enclave-leg2":
            continue
        comp = {
            "type": "library",
            "bom-ref": f"pkg:cargo/{p['name']}@{p['version']}",
            "name": p["name"],
            "version": p["version"],
            "purl": f"pkg:cargo/{p['name']}@{p['version']}",
            "licenses": [{"expression": p["license"]}] if p.get("license") else [],
            "properties": [{"name": "rout:source", "value": p.get("source") or "path"}],
        }
        cs = checksums.get((p["name"], p["version"]))
        if cs:
            comp["hashes"] = [{"alg": "SHA-256", "content": cs}]
        comps.append(comp)
    return comps

def bom(name: str, components: list, root_ref: str) -> dict:
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "rout.be/track-e/" + name + "/" +
                         ",".join(c["bom-ref"] for c in components))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "ROUT / Delplanche", "name": "generate-sbom.py", "version": "1"}],
            "component": {"type": "application", "bom-ref": root_ref, "name": name,
                          "licenses": [{"expression": "MPL-2.0"}]},
            "properties": [{"name": "rout:assurance-tier", "value": "cross-domain-genesis-v0"},
                           {"name": "rout:hardware-claim", "value": "false"}],
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": [c["bom-ref"] for c in components]}],
    }

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wasm", default=str(CRATE / "target/wasm32-unknown-unknown/release/rout_enclave_leg2.wasm"))
    ap.add_argument("--require-wasm", action="store_true")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rust = cargo_components()
    files = {}
    files["sbom-rust.cdx.json"] = bom("rout-enclave-leg2 (Rust)", rust, "pkg:cargo/rout-enclave-leg2@0.1.0")

    wasm_path = pathlib.Path(args.wasm)
    wasm_comps = list(rust)
    if wasm_path.exists():
        wasm_comps.append({
            "type": "file", "bom-ref": "file:rout_enclave_leg2.wasm",
            "name": "rout_enclave_leg2.wasm",
            "hashes": [{"alg": "SHA-256", "content": sha256_file(wasm_path)}],
            "properties": [{"name": "rout:target", "value": "wasm32-unknown-unknown"},
                           {"name": "rout:size-bytes", "value": str(wasm_path.stat().st_size)}],
        })
    elif args.require_wasm:
        print(f"FAIL: wasm artifact missing: {wasm_path}", file=sys.stderr)
        return 1
    else:
        print(f"WARN: wasm artifact missing, SBOM without artifact hash: {wasm_path}", file=sys.stderr)
    files["sbom-wasm.cdx.json"] = bom("rout-enclave-leg2 (WASM)", wasm_comps, "file:rout_enclave_leg2.wasm")

    web_dir = ROOT / "docs/track-e-enclave-audit-avif/web"
    web_comps = [{
        "type": "file", "bom-ref": f"file:web/{p.name}", "name": p.name,
        "hashes": [{"alg": "SHA-256", "content": sha256_file(p)}],
        "properties": [{"name": "rout:size-bytes", "value": str(p.stat().st_size)},
                       {"name": "rout:external-resources", "value": "none (CSP default-src 'none')"}],
    } for p in sorted(web_dir.iterdir()) if p.is_file()]
    files["sbom-web.cdx.json"] = bom("enclave-sign web page", web_comps, "file:web/enclave-sign.html")

    for fname, doc in files.items():
        (out / fname).write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")
        print(f"{fname}: {len(doc['components'])} components sha256={sha256_file(out / fname)}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
