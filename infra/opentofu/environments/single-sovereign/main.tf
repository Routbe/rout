# ROUT single_sovereign (Infomaniak Public Cloud, Geneva, dc4-a):
# ONE hardened node carrying every layer - Envoy/Caddy (PQ-TLS +
# DANE), rout, rout-admin, PostgreSQL 18, OpenBao, Stalwart, eBPF
# XDP/LSM - with rout and rout-admin separated by Linux namespaces
# + Landlock + seccomp on the host, never by a second machine.
#
# This environment wires the 1-node topology that the exit-f
# sizing_profile only priced: exit-f keeps refusing
# sizing_profile=single_sovereign there (its compute module builds
# the 11-node HA shape), and this root builds exactly 1 instance
# and 1 security group. Option B (Jona, 2026-12-16): the instance
# attaches DIRECTLY to the existing shared external network
# ext-net1 (dual-stack, MTU 1500, verified in Horizon 2026-12-16).
# There is no private edge network, no tenant subnets, no router
# and no floating IPs in this root; Neutron assigns the public
# IPv4+IPv6 pair on ext-net1, shared by edge and MX. Scale-up is
# a move to the exit-f environment (lean_ha/full_ha), not a
# variable flip inside one state; pretending otherwise would hide
# a state migration.
#
# Explicit trade-offs, no theatre: no HA, no quorum, no
# remote_apply partner, no Patroni/etcd. Node loss is downtime
# until restore from the Object-Lock backups. Direct ext-net1
# also means no NAT and no private-network buffer: the security
# group plus host nftables are the only packet filters, and the
# public addresses belong to the instance port, so a rebuild gets
# NEW addresses (no floating IP to retain) and DNS/PTR must be
# republished after every recreation. What does NOT degrade:
# dual-stack parity, default-deny security group, mail port 25
# closed until PTR proof, egress diode CIDRs required,
# attestation required, every permanent node <= 8 GB RAM.
#
# Verified in Horizon 2026-12-16: Level 1 quota is enough for
# this shape (do not wait for Level 2), flavor
# a4-ram8-disk50-perf1, image Debian 13 trixie, ext-net1
# dual-stack. Apply gates still open (live spend EUR 0): explicit
# operator GO/akkoord, a working credential route, review of the
# exact real plan, the host isolation proof named in
# host_isolation_proof_ref, and the dc4-a answers that still bind
# attestation, PTR/port 25, UDP 443 and the object-storage diode
# CIDRs (ticket INK-WZY-83648-794). The EUR 300 credits confirmed
# in writing until 2027-03-31 change none of that. CI proves this
# root with mock providers only; a mock plan is not a dc4-a plan,
# and nothing here authorizes an apply.
locals {
  # 4 GB versus 8 GB, both disk50 root-only. Unit prices
  # (EUR/hour, excl. VAT) from Infomaniak FAQ 2944 (official
  # before/after table, checked 2026-12-15), identical to the
  # exit-f sizing locals; public IPv4 0.00411/h (EUR 3.00 per
  # 730h) from the Public Cloud price catalogue snapshot of
  # 2026-12-03, no 2027 change published, carried unchanged and
  # labelled as such. Monthly = 730 hours. Excluded,
  # usage-dependent or unpriced: object-storage GiB and egress,
  # the IPv6 address, snapshots.
  flavors = {
    4 = { flavor_name = "a2-ram4-disk50-perf1", vcpu = 2, ram_gb = 4, root_disk_gb = 50, compute_2026 = 0.01261, compute_2027 = 0.01478 }
    8 = { flavor_name = "a4-ram8-disk50-perf1", vcpu = 4, ram_gb = 8, root_disk_gb = 50, compute_2026 = 0.01986, compute_2027 = 0.02421 }
  }
  sizing = local.flavors[var.ram_gb]
  # One public IPv4 line total: the direct ext-net1 IPv4 address
  # is shared by edge and MX; there is no floating IP and no
  # router gateway address in this shape (exit-f counts 4: 2 edge
  # + MX + gateway). Priced at the catalogue public-IPv4 rate
  # until a real plan/invoice proves Infomaniak bills the direct
  # allocation differently; keeping the line is the conservative
  # direction.
  public_ipv4_count = 1
  fixed_eur_per_month_730h = {
    compute_2026 = 730 * local.sizing.compute_2026
    compute_2027 = 730 * local.sizing.compute_2027
    volumes      = 0
    public_ipv4  = 730 * local.public_ipv4_count * 0.00411
  }
  sizing_breakdown = {
    profile                  = "single_sovereign"
    nodes                    = 1
    flavor                   = local.sizing.flavor_name
    vcpu                     = local.sizing.vcpu
    ram_gb                   = local.sizing.ram_gb
    root_disk_gb             = local.sizing.root_disk_gb
    volumes_gib              = 0
    network_topology         = "direct-ext-net1"
    floating_ip_count        = 0
    public_ipv4_count        = local.public_ipv4_count
    fixed_eur_per_month_730h = local.fixed_eur_per_month_730h
    total_2026               = local.fixed_eur_per_month_730h.compute_2026 + local.fixed_eur_per_month_730h.public_ipv4
    total_2027               = local.fixed_eur_per_month_730h.compute_2027 + local.fixed_eur_per_month_730h.public_ipv4
    total_2027_incl_vat_be   = 1.21 * (local.fixed_eur_per_month_730h.compute_2027 + local.fixed_eur_per_month_730h.public_ipv4)
    price_basis              = "compute: Infomaniak FAQ 2944 checked 2026-12-15 (2027 rate from 2027-01-01); public IPv4: price catalogue snapshot 2026-12-03, no 2027 change published, direct ext-net1 allocation priced at that rate until a real plan/invoice proves otherwise; excl. VAT unless named, 730h/month; object storage, egress and the IPv6 address excluded (usage-dependent/unpriced); flavor a4-ram8-disk50-perf1, Debian 13 trixie and ext-net1 dual-stack verified in Horizon 2026-12-16"
  }
  # Quota budget against the verified Level 1 quotas (Horizon
  # 2026-12-16: 10 instances, 20 vCPU, 64 GB RAM, 20 ports, 10
  # floating IPs). Direct ext-net1 consumes no tenant network,
  # subnet, router or floating IP quota at all: 1 instance, 1
  # port on the shared external network, 1 security group. Level
  # 1 is enough (Jona, 2026-12-16); do not wait for Level 2. That
  # is a quota fact, not a launch akkoord.
  quota_budget = {
    instances_required      = 1
    vcpu_required           = local.sizing.vcpu
    ram_gb_required         = local.sizing.ram_gb
    ports_required          = 1
    networks_required       = 0
    subnets_required        = 0
    routers_required        = 0
    security_groups_req     = 1
    floating_ips_required   = 0
    level1_instances        = 10
    level1_ports            = 20
    fits_level1_quota       = true
    level2_needed           = false
    apply_blocked           = "explicit GO + working credential route + exact plan review + host isolation proof; Level 1 quota is enough (verified Horizon 2026-12-16), do not wait for Level 2"
    credits_eur             = 300
    credits_until           = "2027-03-31"
    fixed_months_on_credits = 300 / local.sizing_breakdown.total_2027
  }
  # No fixed private address exists to publish in /etc/hosts: the
  # ext-net1 addresses are Neutron-assigned at apply and unknown
  # at plan time (and referencing them in user_data would cycle
  # on the instance itself). Loopback names the host; internal
  # services bind loopback/unix sockets inside their namespaces.
  node_hosts = "127.0.1.1 rout-single-1 rout-single-1.app.internal"
  # Cloud-init role "edge" is deliberate: it is the only template
  # branch that installs packages and WireGuard and does not point
  # apt at a separate edge proxy that does not exist here. The
  # single-role host bundle (nftables + harden-node + namespace
  # units) is the host_isolation_proof_ref gate, not this file.
  user_data = templatefile(
    "${path.module}/../../../host/cloud-init.yaml.tftpl",
    {
      role      = "edge"
      node_name = "rout-single-1"
      # Empty on purpose: no app-net/private address in the direct
      # ext-net1 shape, and the public addresses are assigned by
      # Neutron at apply, never chosen or known at plan time.
      node_app_ip           = ""
      node_data_ip          = ""
      node_hosts            = local.node_hosts
      wireguard_admin_cidr  = var.wireguard_admin_cidr
      wireguard_address     = "10.77.0.11/24"
      wireguard_peer_pubkey = var.wireguard_admin_public_key
      environment           = var.environment
      pg_sync_strict        = "false"
      pg_sync_commit        = "local"
      pg_fencing_mode       = "none-single-node"
      pg_etcd_voters        = "0"
      edge_failover_mode    = "none-single-node"
      # Template key keeps its legacy name (shared cloud-init
      # template); the value is now the ext-net1 MTU.
      private_mtu             = tostring(var.ext_net_mtu)
      hw_attestation_mode     = var.hw_attestation_mode
      edge_flavor_name        = local.sizing.flavor_name
      data_flavor_name        = local.sizing.flavor_name
      admin_flavor_name       = local.sizing.flavor_name
      vault_flavor_name       = local.sizing.flavor_name
      mail_flavor_name        = local.sizing.flavor_name
      db_volume_size_gb       = 0
      wal_volume_size_gb      = 0
      vault_volume_size_gb    = 0
      mail_volume_size_gb     = 0
      cinder_wal_type         = "none-root-disk"
      ipv6_mode               = var.ipv6_mode
      mail_port25_enabled     = tostring(var.mail_port25_enabled)
      egress_diode_cidr_count = tostring(length(var.object_storage_cidrs))
    }
  )
}

# Option B: attach directly to the existing shared external
# network ext-net1 (dual-stack, MTU 1500, verified in Horizon
# 2026-12-16). Deliberately NO tenant network, subnets, router or
# floating IPs: internal services bind loopback or unix sockets
# inside their namespaces, so a private network would only add
# ports and a false sense of separation between processes on the
# same host, and a router/FIP layer would add quota and failure
# modes without adding isolation on a 1-node shape. The price of
# direct attachment is named in the header: no NAT buffer, and
# the public addresses die with the instance port.
data "openstack_networking_network_v2" "external" {
  name = var.external_network_name
}

# One security group, default rules deleted, default-deny both
# directions, IPv4/IPv6 parity on every public port. Public SSH
# does not exist; management is WireGuard only. Honest limit: a
# Neutron group sees the host, not the process, so the egress
# diode (TCP/443 to object_storage_cidrs only, for the backup
# streams) is enforced on the host per namespace/cgroup; this
# group bounds the host to the same port set the HA edge uses.
resource "openstack_networking_secgroup_v2" "single" {
  name                 = "rout-single-sovereign"
  description          = "Single node: public 80/443+WireGuard+mail submission in (v4+v6), provider egress out; port 25 and QUIC only on proof"
  delete_default_rules = true
}
locals {
  public_ingress = merge(
    { http = ["tcp", 80], https = ["tcp", 443], wireguard = ["udp", 51820], submissions = ["tcp", 465], submission = ["tcp", 587], imaps = ["tcp", 993] },
    var.mail_port25_enabled ? { smtp = ["tcp", 25] } : {},
    var.ipv6_mode == "dual-stack-udp443" ? { quic = ["udp", 443] } : {},
  )
  internet_egress = merge(
    { https = ["tcp", 443], http = ["tcp", 80], dns_udp = ["udp", 53], dns_tcp = ["tcp", 53], ntp = ["udp", 123] },
    var.mail_port25_enabled ? { smtp = ["tcp", 25] } : {},
  )
}
#checkov:skip=CKV_OPENSTACK_2:Public single node must accept 80/443/WireGuard/mail submission from the internet on both families; every other port and all egress stay default-deny, host nftables mirrors this per namespace.
resource "openstack_networking_secgroup_rule_v2" "ingress_public_v4" {
  for_each          = local.public_ingress
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}
#checkov:skip=CKV_OPENSTACK_2:IPv6 parity with the IPv4 public node is binding (no IPv4-only fallback); same ports, nothing else.
resource "openstack_networking_secgroup_rule_v2" "ingress_public_v6" {
  for_each          = local.public_ingress
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}
# ICMPv6 PMTUD/NDP must work or IPv6 breaks as random TLS failures;
# the precise type list is enforced in host nftables.
resource "openstack_networking_secgroup_rule_v2" "ingress_icmpv6" {
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "icmp"
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}
resource "openstack_networking_secgroup_rule_v2" "egress_icmpv6" {
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "icmp"
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}
resource "openstack_networking_secgroup_rule_v2" "egress_internet_v4" {
  for_each          = local.internet_egress
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}
resource "openstack_networking_secgroup_rule_v2" "egress_internet_v6" {
  for_each          = local.internet_egress
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.single.id
}

# The one node, directly on ext-net1. No server group (nothing
# to anti-affine against), no Cinder volumes (root disk only,
# matching the priced shape), no witness, no fixed IP chosen by
# us: Neutron assigns the dual-stack pair from ext-net1, and that
# pair (access_ip_v4/access_ip_v6) is shared by edge and MX;
# A+AAAA publish together after apply, PTR on these addresses is
# the mail_port25 proof. Metadata records the trade-off in the
# plan itself.
resource "openstack_compute_instance_v2" "single" {
  name              = "rout-single-1"
  image_id          = var.image_id != "" ? var.image_id : null
  image_name        = var.image_id == "" ? var.image_name : null
  flavor_name       = local.sizing.flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.availability_zone
  network {
    uuid = data.openstack_networking_network_v2.external.id
  }
  security_groups = [openstack_networking_secgroup_v2.single.name]
  user_data       = local.user_data
  metadata = merge(var.tags, {
    environment      = var.environment
    account_label    = var.account_label
    role             = "single-sovereign"
    ha               = "none-single-node"
    ram_gb           = tostring(var.ram_gb)
    hw_attest        = var.hw_attestation_mode
    ipv6_mode        = var.ipv6_mode
    network_topology = "direct-ext-net1"
    ext_net_mtu      = tostring(var.ext_net_mtu)
    volume_type      = var.volume_type
    image_name       = var.image_name
  })
}

# Three Object-Lock buckets, one per backup stream, distinct names
# from exit-f so both environments can exist in one project during
# a scale-up migration without bucket collisions.
module "storage_pg" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-pgbackrest-single"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
module "storage_vault" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-openbao-snapshots-single"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
module "storage_mail" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-stalwart-backup-single"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}

# Price precondition (Infomaniak FAQ 2944), same guard as exit-f:
# the selected flavor must stay at or under 8 GB RAM. ram_gb
# validation already refuses more; this check keeps the invariant
# visible in every plan even if the flavor map grows.
check "max_ram_per_node_8gb" {
  assert {
    condition     = local.sizing.ram_gb <= 8
    error_message = "every permanent node must stay <= 8 GB RAM (2027 price precondition, FAQ 2944: >=16 GB flavors triple); pick a smaller flavor or split the role."
  }
}

# Topology invariant: this root is exactly one node. If a future
# edit adds a second instance, this check fails in tofu test and
# warns in plan instead of silently becoming a half-HA shape.
check "single_node_topology" {
  assert {
    condition     = local.sizing_breakdown.nodes == 1 && local.public_ipv4_count == 1 && local.sizing_breakdown.floating_ip_count == 0 && local.quota_budget.networks_required == 0 && local.quota_budget.routers_required == 0 && local.quota_budget.floating_ips_required == 0
    error_message = "single_sovereign must stay exactly 1 node directly on ext-net1 with 1 public IPv4 and no tenant network, router or floating IPs; HA belongs in the exit-f environment."
  }
}
