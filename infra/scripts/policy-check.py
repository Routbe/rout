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
    staging_main = text("opentofu/environments/staging/main.tf")
    staging_outputs = text("opentofu/environments/staging/outputs.tf")
    cloud_init = text("host/cloud-init.yaml.tftpl")
    patroni = text("postgres-ha/patroni/patroni.yml.example")
    roles_sql = text("postgres-ha/postgres/roles.sql")
    etcd = text("postgres-ha/etcd/etcd.yml.example")
    ha_ci = text("postgres-ha/ci/run-ha-pitr.sh")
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
    need(len(groups) == 6 and len(deletes) == 6,
         f"expected 6 security groups (edge/data/witness/admin/vault/mail) "
         f"with delete_default_rules, found {len(groups)}/{len(deletes)}")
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
    for role in ("edge", "data", "witness", "admin", "vault", "mail"):
        rules = text(f"host/nftables/{role}.nft")
        need(bool(rules), f"nftables ruleset missing for {role}")
        for chain in ("input", "forward", "output"):
            need(bool(re.search(rf"chain {chain} \{{[^}}]*policy drop", rules, re.S)),
                 f"{role}.nft {chain} chain is not default-deny")
        need(not re.search(r"^\s+tcp dport 22 accept", rules, re.M),
             f"{role}.nft accepts unscoped tcp/22")

    # Gate G9 strict PostgreSQL HA (2026-12-14): strict synchronous
    # replication with remote_apply, etcd quorum, watchdog fencing.
    # The Patroni contract, the OpenTofu validations and the CI
    # probes must all encode the same policy; any weaker value in
    # any of them fails here, before review.
    for needle, message in [
        ("synchronous_mode: true", "Patroni synchronous_mode must be true"),
        ("synchronous_mode_strict: true",
         "Patroni synchronous_mode_strict must be true (gate G9 strict)"),
        ("synchronous_node_count: 1",
         "exactly one synchronous standby must be configured"),
        ('synchronous_commit: "remote_apply"',
         "synchronous_commit must be remote_apply"),
        ("failsafe_mode: false",
         "failsafe serving without etcd quorum must be off"),
        ("mode: required", "watchdog fencing must be required"),
        ("device: /dev/watchdog", "watchdog device must be configured"),
        ("max_standby_streaming_delay: 0",
         "standby reads must not delay apply (remote_apply ack)"),
    ]:
        need(needle in patroni, message)
    need(not re.search(r"synchronous_mode_strict:\s*false", patroni),
         "non-strict sync degradation found in Patroni config")
    need(not re.search(r'synchronous_commit:\s*"?(on|off|local|remote_write)"?\s*$',
                       patroni, re.M),
         "synchronous_commit weaker than remote_apply in Patroni config")
    need(not re.search(r"failsafe_mode:\s*true", patroni),
         "failsafe_mode true found in Patroni config")
    need(not re.search(r"^\s+mode:\s*(off|automatic)\s*$", patroni, re.M),
         "watchdog fencing not required in Patroni config")
    need(roles_sql.count("SET synchronous_commit = 'remote_apply'") >= 6,
         "every login role must default to remote_apply in roles.sql")
    need(not re.search(r"SET synchronous_commit = '(on|off|local|remote_write)'",
                       roles_sql),
         "weaker per-role synchronous_commit default in roles.sql")
    # etcd quorum: three named voters, witness included.
    for voter in ("rout-data-1", "rout-data-2", "rout-witness-1"):
        need(voter in etcd, f"etcd voter {voter} missing (quorum needs 3)")
    # OpenTofu accepts exactly the strict values, nothing weaker.
    for needle, message in [
        ("var.pg_synchronous_mode_strict == true",
         "OpenTofu must reject non-strict synchronous replication"),
        ('var.pg_synchronous_commit == "remote_apply"',
         "OpenTofu must reject synchronous_commit weaker than remote_apply"),
        ('var.pg_fencing_mode == "watchdog-required"',
         "OpenTofu must reject fencing weaker than watchdog-required"),
        ("var.pg_etcd_voter_count == 3",
         "OpenTofu must reject an etcd voter count other than 3"),
    ]:
        need(needle in staging_vars, message)
    need("pg_ha_policy" in staging_main and "pg_ha_policy" in staging_outputs,
         "strict PG HA policy must be rendered and output by OpenTofu")
    need("pg-ha-policy.env" in cloud_init,
         "data/witness nodes must receive the strict PG HA policy file")
    # CI must keep proving the strict mechanism, not just sync happy path.
    for needle, message in [
        ("synchronous_commit=remote_apply", "CI must run remote_apply"),
        ("strict_blocked_without_sync_standby",
         "CI strict block probe missing"),
        ("strict_recovers_with_sync_standby",
         "CI strict recovery probe missing"),
        ("promoted_primary_blocks_without_peer",
         "CI promoted-primary fencing probe missing"),
    ]:
        need(needle in ha_ci, message)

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
    # 2 listeners + 4 blue/green upstream clusters (PR #124), and
    # every TLS context pins the hybrid group (PR #125 invariant):
    # contexts and pins must be equal in number, exactly six.
    need(envoy.count("ecdh_curves: [X25519MLKEM768, X25519, P-256]") == 6,
         "Envoy variant must pin X25519MLKEM768 on all six TLS contexts")
    need(envoy.count("tls_minimum_protocol_version: TLSv1_3") == 6,
         "Envoy variant must be TLS 1.3 only on all six contexts")
    need(envoy.count("ecdh_curves: [X25519MLKEM768, X25519, P-256]")
         == envoy.count("tls_minimum_protocol_version: TLSv1_3"),
         "every Envoy TLS context must pin X25519MLKEM768")
    need("require_client_certificate: true" in envoy,
         "Envoy admin listener must require client certificates")
    # Blue/green canary: separate colours, health + outlier ejection,
    # filesystem RDS weights, unix-socket admin, zero-IP access log.
    for needle, message in [
        ("app_blue", "Envoy app_blue cluster missing"),
        ("app_green", "Envoy app_green cluster missing"),
        ("rout_admin_blue", "Envoy rout_admin_blue cluster missing"),
        ("rout_admin_green", "Envoy rout_admin_green cluster missing"),
        ("health_checks:", "Envoy clusters need health checks"),
        ("outlier_detection:", "Envoy clusters need outlier ejection"),
        ("path: /run/rout-envoy/rds.json",
         "Envoy weights must come from filesystem RDS"),
        ("pipe: { path: /run/rout-envoy/admin.sock",
         "Envoy admin interface must be a unix socket, not TCP"),
        ("skip_xff_append: true", "Envoy must never append X-Forwarded-For"),
        ("use_remote_address: false",
         "Envoy must not trust downstream remote address for XFF"),
    ]:
        need(needle in envoy, message)
    need("DOWNSTREAM_REMOTE_ADDRESS" not in envoy,
         "Envoy access log must carry no client address (zero-IP)")
    need("port_value: 9901" not in envoy,
         "Envoy admin interface must not listen on TCP 9901")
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

    # Kernel sandbox: policy.json is the source of truth and the
    # systemd drop-ins must match it exactly.
    ks_policy_path = root / "host" / "kernel-sandbox" / "policy.json"
    if ks_policy_path.exists():
        ks = json.loads(ks_policy_path.read_text())["services"]
        required_directives = [
            "NoNewPrivileges=yes", "CapabilityBoundingSet=",
            "ProtectSystem=strict", "PrivateDevices=yes",
            "ProtectKernelModules=yes", "ProtectKernelTunables=yes",
            "LockPersonality=yes", "SystemCallArchitectures=native",
            "SystemCallErrorNumber=EPERM", "RestrictAddressFamilies=",
            "SystemCallFilter=",
        ]
        for service, svc in sorted(ks.items()):
            unit = text(f"host/kernel-sandbox/systemd/{service}.50-kernel-sandbox.conf")
            need(bool(unit), f"kernel-sandbox drop-in missing for {service}")
            for directive in required_directives:
                need(directive in unit,
                     f"{service} drop-in lacks {directive}")
            need(f"User={svc['user']}" in unit,
                 f"{service} drop-in user drifted from policy.json")
            families = "RestrictAddressFamilies=" + " ".join(svc["address_families"])
            need(families in unit,
                 f"{service} address families drifted from policy.json")
            if svc["ip_deny"]:
                need(f"IPAddressDeny={svc['ip_deny']}" in unit,
                     f"{service} IPAddressDeny drifted from policy.json")
            for cidr in svc["ip_allow"]:
                need(f"IPAddressAllow={cidr}" in unit,
                     f"{service} IPAddressAllow {cidr} missing")
            for dangerous in ("~@privileged", "~@mount", "~@module", "~@raw-io"):
                need(dangerous in unit,
                     f"{service} seccomp profile does not subtract {dangerous}")
        # App/admin separation: no shared runtime/socket directory, no
        # shared Landlock writable path, vault/PSP KEKs never on admin.
        app_svc, admin_svc = ks.get("rout-app", {}), ks.get("rout-admin", {})
        need("/run/rout-app" in app_svc.get("landlock_rw", [])
             and "/run/rout-admin" in admin_svc.get("landlock_rw", []),
             "app/admin need separate /run/rout-app and /run/rout-admin")
        need(not (set(app_svc.get("landlock_rw", []))
                  & set(admin_svc.get("landlock_rw", []))),
             "app/admin share a Landlock writable path")
        need("/run/rout" not in app_svc.get("landlock_rw", [])
             and "/run/rout" not in admin_svc.get("landlock_rw", []),
             "legacy shared /run/rout runtime directory is back")
        need("ROUT_VAULT_KEK" in admin_svc.get("secrets", "")
             and "never" in admin_svc.get("secrets", ""),
             "admin policy must state the vault KEK is never present")
        for unit_name, other in (("rout-app", "rout-admin"),
                                 ("rout-admin", "rout-app")):
            unit = text(f"host/kernel-sandbox/systemd/{unit_name}"
                        ".50-kernel-sandbox.conf")
            need(f"InaccessiblePaths=/run/{other}" in unit,
                 f"{unit_name} drop-in must hide /run/{other}")
            need(f"RuntimeDirectory={unit_name}" in unit,
                 f"{unit_name} drop-in must own its runtime directory")
        parser = ks.get("rout-parser-sandbox", {})
        need(parser.get("address_families") == ["AF_UNIX"],
             "parser sandbox must be AF_UNIX only")
        need(parser.get("ip_deny") == "any" and not parser.get("ip_allow"),
             "parser sandbox must deny all IP traffic")
        need(not parser.get("landlock_rw"),
             "parser sandbox must have no Landlock writable path")
        need("deny_connect" in parser.get("ebpf_flags", [])
             and "deny_bind" in parser.get("ebpf_flags", []),
             "parser sandbox eBPF flags must deny connect and bind")
        parser_unit = text("host/kernel-sandbox/systemd/rout-parser-sandbox.50-kernel-sandbox.conf")
        need("PrivateNetwork=yes" in parser_unit,
             "parser sandbox unit must set PrivateNetwork=yes")
        need("InaccessiblePaths=/run/rout-secrets" in parser_unit,
             "parser sandbox must not see the secrets tmpfs")
        # eBPF LSM hooks and loader fail-closed checks.
        lsm = text("host/kernel-sandbox/ebpf/rout_lsm.bpf.c")
        for hook in ("lsm/socket_connect", "lsm/socket_bind", "lsm/sb_mount",
                     "lsm/kernel_load_data", "lsm/bpf", "lsm/ptrace_access_check"):
            need(hook in lsm, f"eBPF LSM hook {hook} missing")
        loader = text("host/kernel-sandbox/ebpf/load-rout-lsm.sh")
        need("/sys/kernel/security/lsm" in loader and "refusing" in loader,
             "eBPF LSM loader must fail closed without bpf in the LSM list")
        # Landlock launcher fail-closed behaviour.
        landlock = text("host/kernel-sandbox/landlock/landlock-exec.c")
        need("ABI" in landlock and "refusing" in landlock
             and "PR_SET_NO_NEW_PRIVS" in landlock,
             "landlock-exec must refuse old ABIs and set no_new_privs")
    else:
        failures.append("host/kernel-sandbox/policy.json missing")

    # dm-verity: panic-on-corruption is required, not merely allowed.
    verify_verity = text("host/dm-verity/verify-verity.sh")
    need("panic-on-corruption' is required" in verify_verity
         or 'panic-on-corruption" is required' in verify_verity
         or "panic-on-corruption is required" in verify_verity,
         "verify-verity.sh must require panic-on-corruption")
    cmdline = text("host/dm-verity/kernel-cmdline.example")
    need("panic-on-corruption" in cmdline and "landlock" in cmdline
         and "bpf" in cmdline,
         "kernel cmdline must carry verity panic plus landlock/bpf LSMs")
    cloud_init = text("host/cloud-init.yaml.tftpl")
    need("kernel.unprivileged_bpf_disabled=2" in cloud_init,
         "cloud-init must disable unprivileged BPF permanently")

    # --- Exit F: kernel, diode, OpenBao, 3-node shapes, parameters ---
    xdp = text("host/kernel-sandbox/ebpf/rout_xdp.bpf.c")
    for needle, message in [
        ('SEC("xdp")', "XDP program section missing"),
        ("STAT_DROP_SYN_PER_SRC", "XDP per-source SYN limit missing"),
        ("STAT_DROP_SYN_GLOBAL", "XDP global SYN limit missing"),
        ("len < 1200", "XDP QUIC Initial 1200-byte minimum missing"),
        ("udp443_enabled", "XDP QUIC must stay disabled until UDP proof"),
        ("0x6b3343cf", "XDP QUIC version check missing"),
    ]:
        need(needle in xdp, message)
    xdp_loader = text("host/kernel-sandbox/ebpf/load-rout-xdp.sh")
    need("xdpdrv" in xdp_loader and "refusing generic fallback" in xdp_loader,
         "XDP loader must require native mode or explicit staging allowance")
    lsm = text("host/kernel-sandbox/ebpf/rout_lsm.bpf.c")
    for needle, message in [
        ("protected_cgroups", "LSM protected cgroups map missing"),
        ("protected_tgids", "LSM protected tgids map missing"),
        ("lsm/file_open", "LSM file_open proc-mem wall missing"),
        ("task_is_protected", "LSM target-side ptrace protection missing"),
        ("PROC_SUPER_MAGIC", "LSM procfs identification missing"),
    ]:
        need(needle in lsm, message)
    ks_path = root / "host" / "kernel-sandbox" / "policy.json"
    if ks_path.exists():
        ks_doc = json.loads(ks_path.read_text())
        protected = {name for name, svc in ks_doc["services"].items()
                     if svc.get("protected")}
        need(protected == {"openbao", "rout-app", "rout-admin"},
             f"LSM protected services must be openbao/rout-app/rout-admin, "
             f"found {sorted(protected)}")
        need(ks_doc.get("xdp", {}).get("udp443_enabled_default") is False,
             "XDP UDP/443 must default to disabled until UDP proof")
    diode = text("scripts/render-egress-diode.py")
    need("diode stays closed" in diode and "default route" in diode,
         "egress diode renderer must refuse empty/default-route CIDRs")
    need("data_egress_diode_v4" in network and "vault_egress_diode_v4" in network
         and "mail_egress_diode_v4" in network,
         "diode security-group rules missing for data/vault/mail")
    need("object_storage_cidrs" in network and "private_mtu" in network
         and "ipv6_mode" in network and "mail_port25_enabled" in network,
         "network module must carry the Exit F parameters")
    compute_vars = text("opentofu/modules/compute/variables.tf")
    need("cinder_wal_type" in compute_vars and "data_node_count" in compute_vars
         and "vault_node_count" in compute_vars,
         "compute module must carry WAL type and node counts")
    edge_vars_exit = text("opentofu/modules/edge/variables.tf")
    need("failover_mode" in edge_vars_exit
         and "vrrp-allowed-address-pairs" in edge_vars_exit
         and "fip-api-move" in edge_vars_exit,
         "edge module must carry the failover shapes")
    exit_vars = text("opentofu/environments/exit-f/variables.tf")
    for var in ("edge_failover_mode", "private_mtu", "hw_attestation_mode",
                "object_storage_cidrs", "cinder_wal_type", "ipv6_mode",
                "mail_port25_enabled"):
        need(f'variable "{var}"' in exit_vars,
             f"exit-f environment must require {var}")
        need(f'variable "{var}"' in staging_vars,
             f"staging environment must carry {var}")
    need("none-staging-only" not in exit_vars.split(
        'variable "hw_attestation_mode"')[1].split("variable ")[0].split(
        "contains(")[1].split(")")[0],
        "exit-f must not accept unattested production")
    bao = text("secrets/openbao/openbao.hcl.example")
    need("disable_mlock = false" in bao, "OpenBao mlock must stay enabled")
    need(bao.count("retry_join {") == 3, "OpenBao Raft must join through all 3 peers")
    need('seal "shamir"' in bao, "OpenBao Shamir seal contract missing")
    patroni3 = text("postgres-ha/patroni/patroni-3node.yml.example")
    for needle, message in [
        ("synchronous_mode_strict: true", "3-node Patroni strict sync missing"),
        ('synchronous_commit: "remote_apply"', "3-node Patroni remote_apply missing"),
        ("mode: required", "3-node Patroni watchdog fencing missing"),
        ("rout-data-3.app.internal:2379", "3-node Patroni etcd voters missing"),
    ]:
        need(needle in patroni3, message)
    etcd3 = text("postgres-ha/etcd/etcd-3node.yml.example")
    need("rout-data-3=https://" in etcd3 and "rout-witness-1" not in etcd3,
         "3-node etcd must vote per data node without the witness")
    envoy_exit = text("edge/envoy.yaml")
    need(envoy_exit.count("session_ticket_keys:") == 2,
         "Envoy public+admin listeners must carry shared ticket keys")
    need("ticket-key-current" in envoy_exit and "session_timeout: 3600s" in envoy_exit,
         "Envoy ticket-key files/timeout missing")
    ticket = text("scripts/ticket-key-rotation.py")
    need("RAM-only" in ticket and "KEY_BYTES = 80" in ticket,
         "ticket-key rotation must enforce RAM-only 80-byte keys")
    attest = text("scripts/host-attestation-gate.py")
    need("refusing to serve unattested" in attest
         and "presence is not verification" in attest,
         "host attestation gate must refuse unattested production and unverified quotes")
    decision = text("exit-f/README.md")
    for needle in ("edge_failover_mode", "private_mtu", "hw_attestation_mode",
                   "object_storage_cidrs", "cinder_wal_type", "ipv6_mode",
                   "mail_port25_enabled", "INK-WZY-83648-794"):
        need(needle in decision, f"dc4-a decision matrix must cover {needle}")

    # single_sovereign: wired 1-node topology in its own environment,
    # ram_gb an explicit 4-or-8 decision, pre-apply gate runs it, and
    # exit-f keeps refusing the profile in the 11-node root.
    single_vars = text("opentofu/environments/single-sovereign/variables.tf")
    single_main = text("opentofu/environments/single-sovereign/main.tf")
    single_tests = text(
        "opentofu/environments/single-sovereign/tests/single_sovereign.tftest.hcl")
    need('variable "ram_gb"' in single_vars
         and "contains([4, 8], var.ram_gb)" in single_vars,
         "single-sovereign ram_gb must be an explicit 4-or-8 decision")
    need('variable "host_isolation_proof_ref"' in single_vars,
         "single-sovereign must gate apply on the host isolation proof")
    need(single_main.count('resource "openstack_compute_instance_v2"') == 1
         and 'check "single_node_topology"' in single_main
         and 'check "max_ram_per_node_8gb"' in single_main,
         "single-sovereign must stay exactly 1 instance with topology and 8 GB checks")
    need("single_sovereign_4gb_topology_and_cost" in single_tests
         and "single_sovereign_8gb_topology_and_cost" in single_tests
         and "ram_above_8gb_rejected" in single_tests,
         "single-sovereign mock tests must cover 4 GB, 8 GB and the >8 GB refusal")
    need("staging exit-f single-sovereign" in text("scripts/pre-apply-gate.sh"),
         "pre-apply gate must validate the single-sovereign environment")
    need("environments/single-sovereign" in text(
        "opentofu/environments/exit-f/main.tf"),
         "exit-f must point single_sovereign at its wired environment")

    # postgres-eu Pad A (Draft #325): private-only DB node in dc4-a,
    # 0 public 5432/6432, LUKS2 data volume starting on CEPH_1_perf1,
    # perf2 gated on ticket INK-WZY-83648-794, DATABASE_URL stays on
    # Neon until the cutover generation. Blueprint:
    # docs/POSTGRES-EU-DC4A-BLUEPRINT.md.
    pg_vars = text("opentofu/environments/postgres-eu/variables.tf")
    pg_main = text("opentofu/environments/postgres-eu/main.tf")
    pg_tests = text(
        "opentofu/environments/postgres-eu/tests/postgres_eu.tftest.hcl")
    need('default     = "CEPH_1_perf1"' in pg_vars
         and 'contains(["CEPH_1_perf1", "CEPH_1_perf2"], var.data_volume_type)'
         in pg_vars,
         "postgres-eu data volume must start on CEPH_1_perf1 with perf2 as the only other type")
    need("perf2_activation_ref" in pg_vars
         and "INK-WZY-83648-794" in pg_vars
         and "INK-WZY-83648-794" in pg_main,
         "postgres-eu perf2 must stay gated on ticket INK-WZY-83648-794")
    need('variable "go_evidence_ref"' in pg_vars
         and "contains([4, 8], var.ram_gb)" in pg_vars,
         "postgres-eu must gate apply on the GO reference and keep RAM an explicit 4-or-8 decision")
    need(pg_main.count('resource "openstack_compute_instance_v2"') == 1
         and 'resource "openstack_networking_floatingip_v2"' not in pg_main
         and 'check "private_only_topology"' in pg_main
         and 'check "max_ram_per_node_8gb"' in pg_main,
         "postgres-eu must stay exactly 1 private-only instance, no floating IP, with topology and 8 GiB checks")
    need(pg_main.count('remote_ip_prefix  = "${local.app_private_ip}/32"') >= 2
         and not re.search(
             r'remote_ip_prefix\s*=\s*"0\.0\.0\.0/0"[^}]*direction\s*=\s*"ingress"',
             pg_main, re.S)
         and not re.search(
             r'direction\s*=\s*"ingress"[^}]*remote_ip_prefix\s*=\s*"0\.0\.0\.0/0"',
             pg_main, re.S),
         "postgres-eu ingress 6432/5432 must be scoped to the app private /32, never 0.0.0.0/0")
    need("private_only_db_node_on_perf1" in pg_tests
         and "perf2_without_ticket_activation_is_refused" in pg_tests
         and "ram_above_8gb_is_refused" in pg_tests,
         "postgres-eu mock tests must cover perf1 topology, perf2 refusal and the >8 GiB refusal")
    need("single-sovereign postgres-eu" in text("scripts/pre-apply-gate.sh"),
         "pre-apply gate must validate the postgres-eu environment")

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
        if "tests" in path.parts or ".terraform" in path.parts:
            # .terraform holds downloaded provider binaries after a
            # gate init, not source; scanning them is memory, not proof.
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
    print("PASS policy-check: dual-stack shapes, default-deny, admin mTLS gate, "
          "strict PG sync (gate G9), PQ hybrid TLS, "
          "kernel sandbox profiles, app/admin separation, "
          "Envoy blue/green canary, dm-verity panic, "
          "Exit F XDP/LSM/diode/OpenBao/3-node/parameters, "
          "28-name manifest, no secret-shaped values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
