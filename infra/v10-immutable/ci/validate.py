#!/usr/bin/env python3
"""Invariant validator for infra/v10-immutable.

Cross-checks topology.json (single source) against nft/*.nft,
mkosi/*/mkosi.conf + mkosi.repart/*, egress-proxy allowlist example
and admin-edge examples. Any drift, widened egress, weakened boot
validation or secret-shaped material fails. Mutant tests in
test_v10.py prove each check can actually fail.

This validates configuration contracts. It does not prove a booted
image, a staging vTPM, or a live firewall; those are staging gates
named in ../README.md.
"""

from __future__ import annotations

import configparser
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ZERO_OUTBOUND = {"db-identity", "db-public", "db-audit"}
NO_INTERNET_EGRESS = ZERO_OUTBOUND | {"id", "admin", "public", "mail-worker"}
ROLES = ("admin", "id", "public")


def fail(msg: str) -> None:
    raise AssertionError(msg)


def parse_nft(text: str) -> dict[str, list[str]]:
    """Return {chain: [rule lines]} for our generated ruleset shape."""
    code = "\n".join(l for l in text.splitlines()
                      if not l.strip().startswith("#"))
    if "flush ruleset" in code:
        fail("flush ruleset is forbidden (deletes co-resident chains)")
    chains: dict[str, list[str]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"chain (\w+) \{", line)
        if m:
            current = m.group(1)
            chains[current] = []
            continue
        if line == "}" and current:
            current = None
            continue
        if current and line and not line.startswith("#"):
            chains[current].append(line)
    return chains


def check_nft(root: pathlib.Path, topo: dict) -> None:
    nodes = topo["nodes"]
    flows = {(f["from"], f["to"], f["port"]) for f in topo["flows"]}
    for node, meta in nodes.items():
        path = root / "nft" / f"{node}.nft"
        if not path.exists():
            fail(f"missing nft ruleset for {node}")
        chains = parse_nft(path.read_text())
        for chain in ("input", "forward", "output"):
            if chain not in chains:
                fail(f"{node}: missing {chain} chain")
            if not any("policy drop" in r for r in chains[chain]):
                fail(f"{node}/{chain}: policy must be drop")
        out = chains["output"]
        # Every new-outbound accept must be an enumerated topology flow,
        # loopback, established, or ICMPv6 ND/errors.
        for rule in out:
            if "accept" not in rule:
                continue
            if rule.startswith(("oif lo", "ct state established",
                                "icmpv6 type")):
                continue
            m = re.match(r"ip daddr (\S+) (tcp|udp) dport (\d+) accept", rule)
            if node == "egress-proxy" and rule.startswith("tcp dport 443"):
                continue  # the single internet-egress rule, by design
            if not m:
                fail(f"{node}/output: unenumerated accept: {rule}")
            daddr, _proto, port = m.group(1), m.group(2), int(m.group(3))
            if daddr == topo["resolver"] and node == "egress-proxy":
                if port != 53:
                    fail("egress-proxy resolver rule must be port 53")
                continue
            targets = [n for n, v in nodes.items() if v["ip"] == daddr]
            if not targets or (node, targets[0], port) not in flows:
                fail(f"{node}/output: {rule} is not a topology flow")
        if node in ZERO_OUTBOUND:
            extra = [r for r in out if "accept" in r and not r.startswith(
                ("oif lo", "ct state established", "icmpv6 type"))]
            if extra:
                fail(f"{node}: zero-outbound violated: {extra}")
        if node in NO_INTERNET_EGRESS:
            for rule in out:
                if re.search(r"(tcp|udp) dport (80|443|53)\b", rule) and \
                        "ip daddr 10.20.0." not in rule:
                    fail(f"{node}: internet egress rule present: {rule}")
        # Input: internal accepts only from enumerated sources.
        for rule in chains["input"]:
            m = re.match(r"ip saddr (\S+) tcp dport (\d+) accept", rule)
            if m:
                saddr, port = m.group(1), int(m.group(2))
                if saddr == topo["backup_puller"]:
                    if node not in ZERO_OUTBOUND or port != 5432:
                        fail(f"{node}/input: backup puller only to DBs:5432")
                    continue
                sources = [n for n, v in nodes.items() if v["ip"] == saddr]
                if not sources or (sources[0], node, port) not in flows:
                    fail(f"{node}/input: {rule} is not a topology flow")
    # Forbidden routes must be absent everywhere, explicitly.
    forbidden = [("public", "db-identity"), ("public", "db-audit"),
                 ("public", "admin"), ("admin", "db-identity"),
                 ("id", "egress-proxy"), ("id", "public")]
    for frm, to in forbidden:
        text = (root / "nft" / f"{frm}.nft").read_text()
        if f"ip daddr {nodes[to]['ip']}" in text:
            fail(f"forbidden route {frm} -> {to} present in nft")


def check_mkosi(root: pathlib.Path) -> None:
    required = {
        ("Distribution", "distribution"): "debian",
        ("Distribution", "release"): "trixie",
        ("Output", "format"): "disk",
        ("Content", "bootable"): "yes",
        ("Content", "bootloader"): "systemd-boot",
        ("Content", "shimbootloader"): "none",
        ("Content", "unifiedkernelimages"): "yes",
        ("Content", "autologin"): "no",
        ("Content", "ssh"): "no",
        ("Validation", "secureboot"): "yes",
        ("Validation", "securebootautoenroll"): "no",
        ("Validation", "verity"): "yes",
        ("Validation", "signexpectedpcr"): "yes",
        ("Validation", "checksum"): "yes",
    }
    seen_cmdlines = {}
    for role in ROLES:
        path = root / "mkosi" / role / "mkosi.conf"
        text = path.read_text()
        if "PRIVATE KEY" in text or "RootPassword" in text:
            fail(f"{role}: secret material or RootPassword in mkosi.conf")
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.optionxform = str.lower
        cp.read_string(text)
        for (section, key), want in required.items():
            got = cp.get(section, key, fallback=None)
            if got != want:
                fail(f"{role}: [{section}] {key}={got!r}, want {want!r}")
        if cp.get("Output", "imageid") != f"rout-v10-{role}":
            fail(f"{role}: ImageId drift")
        cmdline = cp.get("Content", "kernelcommandline")
        for token in (f"rout.role={role}", "panic-on-corruption",
                      "lockdown=confidentiality", "module.sig_enforce=1"):
            if token not in cmdline:
                fail(f"{role}: cmdline missing {token}")
        if "roothash=" in cmdline:
            fail(f"{role}: roothash is added by mkosi from repart, "
                 "never hand-written")
        if re.search(r"\b(init=/bin/(ba)?sh|systemd\.unit=rescue|"
                     r"rd\.shell|break=)", cmdline):
            fail(f"{role}: rescue/shell cmdline token forbidden")
        seen_cmdlines[role] = cmdline
        pkgs = cp.get("Content", "packages").split()
        for banned in ("openssh-server", "openssh-client", "curl", "wget",
                       "sudo"):
            if banned in pkgs:
                fail(f"{role}: banned package {banned} in immutable image")
        # Signing keys must be outside the repo tree.
        for key in ("securebootkey", "veritykey", "signexpectedpcrkey"):
            val = cp.get("Validation", key)
            if not val.startswith("/run/rout-signing/"):
                fail(f"{role}: {key} must be injected at build time, "
                     f"got {val}")
        repart = root / "mkosi" / role / "mkosi.repart"
        expect = {
            "00-esp.conf": {"type": "esp"},
            "10-root.conf": {"type": "root", "verity": "data",
                             "veritymatchkey": "root", "format": "erofs"},
            "20-root-verity.conf": {"type": "root-verity",
                                    "verity": "hash",
                                    "veritymatchkey": "root"},
            "30-root-verity-sig.conf": {"type": "root-verity-sig",
                                        "verity": "signature",
                                        "veritymatchkey": "root"},
            "40-var.conf": {"type": "var", "encrypt": "tpm2"},
        }
        for fname, kv in expect.items():
            cp2 = configparser.ConfigParser(interpolation=None, strict=False)
            cp2.optionxform = str.lower
            cp2.read_string((repart / fname).read_text())
            for k, v in kv.items():
                if cp2.get("Partition", k, fallback=None) != v:
                    fail(f"{role}/{fname}: {k} != {v}")
    # Roles differ only by identity, not by security posture.
    base = seen_cmdlines["admin"].replace("rout.role=admin", "rout.role=X")
    for role in ("id", "public"):
        if seen_cmdlines[role].replace(f"rout.role={role}",
                                       "rout.role=X") != base:
            fail(f"cmdline security posture drift between admin and {role}")


def check_admin_edge(root: pathlib.Path) -> None:
    wg = (root / "admin-edge" / "wg-admin.conf.example").read_text()
    if "AllowedIPs = 0.0.0.0/0" in wg or "AllowedIPs = ::/0" in wg:
        fail("WG server example must pin each operator to a /32")
    if "PrivateKey = <" not in wg:
        fail("WG example must contain placeholders, never real keys")
    if re.search(r"(PrivateKey|PresharedKey) = [A-Za-z0-9+/]{40,}=", wg):
        fail("real-looking WireGuard key in example")
    caddy = (root / "admin-edge" / "Caddyfile.admin.example").read_text()
    for token in ("mode require_and_verify", "trust_pool file",
                  "bind 10.20.0.13"):
        if token not in caddy:
            fail(f"admin Caddyfile missing {token!r}")
    if "mode verify_if_given" in caddy or "mode request" in caddy:
        fail("admin mTLS must be require_and_verify, never optional")


def check_proxy(root: pathlib.Path) -> None:
    sys.path.insert(0, str(root / "egress-proxy"))
    import proxy  # noqa: PLC0415
    allow = proxy.load_allowlist(
        str(root / "egress-proxy" / "allowlist.example.json"))
    if allow.get("rout-public") != frozenset():
        fail("example allowlist: rout-public must start empty")
    unit = (root / "egress-proxy" / "rout-egress-proxy.service").read_text()
    for token in ("DynamicUser=yes", "ProtectSystem=strict",
                  "CapabilityBoundingSet=", "NoNewPrivileges=yes",
                  "--mtls-cert"):
        if token not in unit:
            fail(f"proxy unit missing {token!r}")
    if "--allow-plaintext-clients" in unit:
        fail("production proxy unit must never allow plaintext clients")


def check_no_secrets(root: pathlib.Path) -> None:
    for path in root.rglob("*"):
        if path.is_file() and path.suffix not in (".pyc",):
            text = path.read_text(errors="ignore")
            if re.search(r"BEGIN [A-Z ]*PRIVATE KEY", text):
                fail(f"private key material in {path}")
            if re.search(r"AKIA[0-9A-Z]{16}", text):
                fail(f"cloud key shape in {path}")


def validate(root: pathlib.Path = ROOT) -> list[str]:
    topo = json.loads((root / "topology.json").read_text())
    if topo["sequence"] != ["admin", "id", "public"]:
        fail("migration sequence decision drifted: admin -> id -> public")
    check_nft(root, topo)
    check_mkosi(root)
    check_admin_edge(root)
    check_proxy(root)
    check_no_secrets(root)
    return ["nft/topology", "mkosi/repart", "admin-edge", "proxy",
            "no-secrets"]


if __name__ == "__main__":
    try:
        done = validate()
    except AssertionError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        raise SystemExit(1)
    print("ok v10-immutable invariants:", ", ".join(done))
