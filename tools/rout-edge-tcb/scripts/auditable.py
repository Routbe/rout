#!/usr/bin/env python3
"""cargo-auditable-compatible .dep-v0 embedding, offline.

The cargo-auditable plugin is NOT installed on this machine and
cannot be fetched in the frozen/offline build (BLOCKED, see
REPORT.md). This script does the same embedding the plugin
does -- zlib-compressed JSON dependency list in an ELF section
named .dep-v0 -- generated from the committed Cargo.lock, then
verifies it back out of the binary with readelf + decompress.
It does not claim to be the plugin; CI installs the real
plugin and runs `cargo auditable build` there.
Usage: auditable.py <binary> <Cargo.lock> <out-binary>"""
import json
import re
import subprocess
import sys
import zlib


def parse_lock(path):
    text = open(path).read()
    pkgs = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'name = "([^"]+)"', block).group(1)
        version = re.search(r'version = "([^"]+)"', block).group(1)
        src = re.search(r'source = "([^"]+)"', block)
        cksum = re.search(r'checksum = "([^"]+)"', block)
        deps = []
        m = re.search(r"dependencies = \[(.*?)\]", block, re.S)
        if m:
            deps = re.findall(r'"([^"]+)"', m.group(1))
        pkgs.append({
            "name": name,
            "version": version,
            "source": src.group(1) if src else "local",
            "checksum": cksum.group(1) if cksum else None,
            "dependencies": deps,
            "kind": "run",
            "root": src is None,
        })
    return pkgs


def main():
    binary, lock, out = sys.argv[1], sys.argv[2], sys.argv[3]
    pkgs = parse_lock(lock)
    payload = json.dumps({"packages": pkgs}, separators=(",", ":")).encode()
    comp = zlib.compress(payload, 9)
    open("/tmp/dep-v0.zlib", "wb").write(comp)
    # If the real cargo-auditable plugin already embedded
    # .dep-v0 (CI path), update it in place; --add-section
    # refuses duplicates. Verify the plugin payload first.
    hdr0 = subprocess.run(["readelf", "-S", binary],
                          capture_output=True, text=True).stdout
    if ".dep-v0" in hdr0:
        subprocess.run(
            ["objcopy", "--dump-section", ".dep-v0=/tmp/dep-v0.plugin",
             binary, "/dev/null"], check=True)
        plugin = json.loads(zlib.decompress(open("/tmp/dep-v0.plugin", "rb").read()))
        names = sorted(p["name"] for p in plugin["packages"])
        ours = sorted(p["name"] for p in pkgs)
        print(f"cargo-auditable plugin .dep-v0 present: {len(names)} packages")
        # Plugin counts the shipped binary's graph (28); the
        # lockfile also carries build/dev-only entries (30).
        # Require subset + root, report the difference.
        assert set(names) <= set(ours), (names, ours)
        assert "rout-edge-tcb" in names
        print(f"lock-only packages: {sorted(set(ours) - set(names))}")
        op = "--update-section"
    else:
        op = "--add-section"
    subprocess.run(
        ["objcopy", op, ".dep-v0=/tmp/dep-v0.zlib",
         "--set-section-flags", ".dep-v0=readonly,data", binary, out],
        check=True,
    )
    # Verify: section present + payload round-trips.
    hdr = subprocess.run(["readelf", "-S", out], capture_output=True, text=True).stdout
    assert ".dep-v0" in hdr, "dep-v0 section missing"
    raw = subprocess.run(
        ["objcopy", "--dump-section", ".dep-v0=/tmp/dep-v0.out", out, "/dev/null"],
        check=True,
    )
    back = json.loads(zlib.decompress(open("/tmp/dep-v0.out", "rb").read()))
    assert back["packages"] == pkgs
    roots = [p["name"] for p in pkgs if p["root"]]
    print(f"auditable .dep-v0 embedded: {len(pkgs)} packages "
          f"({len(payload)}B json -> {len(comp)}B zlib), root={roots}")
    for p in pkgs:
        print(f"  {p['name']} {p['version']} {p['source']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
