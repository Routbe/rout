#!/usr/bin/env python3
"""Static policy invariants for infra/, fail-closed, no network.

These are the checks a reviewer would otherwise do by eye: no public
SSH, no HTTP/3 claim, dual-stack parity shapes present, default-deny
everywhere, admin mTLS gate present, no secret-shaped values, no
apply-able default that skips the Q7 proof.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    path = ROOT / rel
    return path.read_text() if path.exists() else ""


def check(root: Path = ROOT) -> list[str]:
    failures: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    def text(rel: str) -> str:
        path = root / rel
        return path.read_text() if path.exists() else ""

    network = text("opentofu/modules/network/main.tf")
    edge = text("opentofu/modules/edge/main.tf")
    edge_vars = text("opentofu/modules/edge/variables.tf")
    compute = text("opentofu/modules/compute/main.tf")
    staging_vars = text("opentofu/environments/staging/variables.tf")
    caddy = text("edge/Caddyfile")

    # Dual-stack: both shapes, no IPv4-only mode, Q7 proof required.
    need('contains(["octavia", "own-edge"], var.mode)' in edge_vars,
         "edge mode must be exactly octavia or own-edge")
    need("q7_evidence_ref" in edge_vars and "q7_evidence_ref" in staging_vars,
         "Q7 evidence reference must be a required variable")
    need("edge_v6" in network and "ipv6_ra_mode" in network,
         "network module must model the tenant IPv6 subnet")
    need("edge_ingress_public_v6" in network and "edge_egress_internet_v6" in network,
         "IPv6 security-group parity rules missing")
    need("edge_ingress_icmpv6" in network, "ICMPv6 PMTUD/NDP rule missing")
    need('openstack_lb_loadbalancer_v2" "edge_v6"' in edge,
         "paired IPv6 Octavia load balancer missing")
    need('openstack_networking_floatingip_v2" "node_v6"' in edge,
         "own-edge floating IPv6 per node missing")

    # Default-deny: every security group deletes default rules.
    groups = re.findall(r'resource "openstack_networking_secgroup_v2"', network)
    deletes = re.findall(r"delete_default_rules\s*=\s*true", network)
    need(len(groups) == 4 and len(deletes) == 4,
         f"expected 4 security groups with delete_default_rules, found {len(groups)}/{len(deletes)}")
    # No public SSH and no HTTP/3 anywhere in the OpenTofu.
    tofu = network + edge + compute
    need(not re.search(r'remote_ip_prefix\s*=\s*"(0\.0\.0\.0/0|::/0)"[^}]*port_range_min\s*=\s*22', tofu, re.S),
         "public SSH security-group rule found")
    need("443/udp" not in tofu.replace("No 443/udp", "").replace("no 443/udp", ""),
         "HTTP/3 UDP claim found before UDP proof")
    # Admin pair exists and is app-net only.
    need('openstack_compute_instance_v2" "admin"' in compute, "dedicated admin pair missing")
    admin_block = compute.split('openstack_compute_instance_v2" "admin"', 1)[-1]
    need("edge_network_id" not in admin_block.split("resource \"openstack_blockstorage")[0],
         "admin nodes must not attach to edge-net")

    # nftables: default-deny input/forward/output per role.
    for role in ("edge", "data", "witness", "admin"):
        rules = text(f"host/nftables/{role}.nft")
        need(bool(rules), f"nftables ruleset missing for {role}")
        for chain in ("input", "forward", "output"):
            need(bool(re.search(rf"chain {chain} \{{[^}}]*policy drop", rules, re.S)),
                 f"{role}.nft {chain} chain is not default-deny")
        need(not re.search(r"^\s+tcp dport 22 accept", rules, re.M),
             f"{role}.nft accepts unscoped tcp/22")

    # Admin mTLS gate in the edge config.
    need("rout.dlp.li" in caddy, "admin vhost missing from Caddyfile")
    need("mode require_and_verify" in caddy, "admin mTLS require_and_verify missing")
    need("ADMIN_CLIENT_CN" in caddy, "admin client allowlist missing")
    need("x25519mlkem768" in caddy, "hybrid PQ curve pin missing")
    need("protocols h1 h2" in caddy, "HTTP/3 must stay off until UDP proof")
    # Post-quantum profile: hybrid group pinned on every leg, internal
    # service-mTLS upstreams, Envoy variant at parity, root self-host
    # Caddyfile pinned too. Own-edge is definitive (no Octavia amphorae).
    need(caddy.count("tls_curves x25519mlkem768") == 2,
         "internal mTLS legs must pin x25519mlkem768")
    need(caddy.count("tls_client_auth") == 2,
         "internal upstreams must present the rout_edge client certificate")
    need("reverse_proxy app-blue:3000" not in caddy,
         "plain-HTTP internal upstream found")
    need("no Octavia amphorae" in caddy, "own-edge decision must stay explicit")
    envoy = text("edge/envoy.yaml")
    need(envoy.count("ecdh_curves: [X25519MLKEM768, X25519, P-256]") == 4,
         "Envoy variant must pin X25519MLKEM768 on all four TLS contexts")
    need("require_client_certificate: true" in envoy,
         "Envoy admin listener must require client certificates")
    root_caddy = text("../Caddyfile")
    need(root_caddy.count("curves x25519mlkem768") == 2,
         "root self-host Caddyfile must pin x25519mlkem768 on both vhosts")

    # Secret manifest completeness.
    manifest_path = root / "secrets" / "rotation-manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        total = len(manifest["old_admin_sensitive_rotate_revoke"]) + len(manifest["old_admin_config_delete_copy"])
        need(total == 28, f"rotation manifest must list 28 old-admin names, found {total}")
        need("BREVO_API_KEY" in manifest["phase6a_mail_unification"]["remove_brevo_names"],
             "Phase 6A Brevo removal list incomplete")
    else:
        failures.append("secrets/rotation-manifest.json missing")

    # No secret-shaped values in infra/ (names and placeholders only).
    # A pure command substitution ("$(openssl rand ...)") is generated
    # throwaway material, not a literal value, so it is not flagged;
    # every literal quoted value still is.
    secret_patterns = [
        re.compile(r"(?i)(password|secret|token|api[_-]?key)\s*=\s*\"(?!\$\()[^\"]{8,}\""),
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ]
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix in (".pyc",):
            continue
        if "tests" in path.parts:
            continue
        content = path.read_text(errors="ignore")
        for pattern in secret_patterns:
            if pattern.search(content):
                failures.append(f"secret-shaped value in {path.relative_to(root)}")
    return failures


def main() -> int:
    failures = check()
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("PASS policy-check: dual-stack shapes, default-deny, admin mTLS gate, PQ hybrid TLS, "
          "28-name manifest, no secret-shaped values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
