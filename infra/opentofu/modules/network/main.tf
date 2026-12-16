# Three networks, fixed IPs, one security group per role, native
# dual-stack public edge. Design: infra/README.md.
#
# edge-net 10.10.1.0/24 + tenant IPv6 /64   edge-1/2, LB VIPs, router
# app-net  10.10.2.0/24  edge/data/witness/admin, NO router
# data-net 10.10.3.0/24  data pair only, NO router, replication only
#
# app-net and data-net never get a router interface: data, witness and
# admin nodes have no internet route by construction, not by policy.
# Every security group uses delete_default_rules with explicit ingress
# AND egress rules (default-deny both directions). Public SSH does not
# exist on either family; management is WireGuard to the edge hosts.
# No 443/udp (HTTP/3) until UDP is proven end-to-end on both families.

resource "openstack_networking_network_v2" "edge" {
  name           = "rout-edge-net"
  admin_state_up = true
}
resource "openstack_networking_network_v2" "app" {
  name           = "rout-app-net"
  admin_state_up = true
  mtu            = var.private_mtu
}
resource "openstack_networking_network_v2" "data" {
  name           = "rout-data-net"
  admin_state_up = true
  mtu            = var.private_mtu
}

resource "openstack_networking_subnet_v2" "edge_v4" {
  name            = "rout-edge-subnet-v4"
  network_id      = openstack_networking_network_v2.edge.id
  cidr            = "10.10.1.0/24"
  ip_version      = 4
  enable_dhcp     = true
  dns_nameservers = var.dns_nameservers_v4
}
resource "openstack_networking_subnet_v2" "edge_v6" {
  name         = "rout-edge-subnet-v6"
  network_id   = openstack_networking_network_v2.edge.id
  cidr         = var.edge_ipv6_cidr
  ip_version   = 6
  enable_dhcp  = var.ipv6_address_mode != "slaac"
  ipv6_ra_mode = var.ipv6_ra_mode
  # Neutron requires address mode == RA mode when both are set.
  ipv6_address_mode = var.ipv6_address_mode
  dns_nameservers   = var.dns_nameservers_v6
}
resource "openstack_networking_subnet_v2" "app" {
  name        = "rout-app-subnet"
  network_id  = openstack_networking_network_v2.app.id
  cidr        = "10.10.2.0/24"
  ip_version  = 4
  enable_dhcp = true
  # Resolver = edge hosts (dnsmasq relay). Internal nodes never resolve
  # public names directly; they have no route to do so.
  dns_nameservers = ["10.10.2.11", "10.10.2.12"]
}
resource "openstack_networking_subnet_v2" "data" {
  name        = "rout-data-subnet"
  network_id  = openstack_networking_network_v2.data.id
  cidr        = "10.10.3.0/24"
  ip_version  = 4
  enable_dhcp = true
  # Replication only. No router, no DNS, no internet route, ever.
}

data "openstack_networking_network_v2" "external" {
  name = var.external_network_name
}

resource "openstack_networking_router_v2" "edge" {
  name                = "rout-edge-router"
  admin_state_up      = true
  external_network_id = data.openstack_networking_network_v2.external.id
}
resource "openstack_networking_router_interface_v2" "edge_v4" {
  router_id = openstack_networking_router_v2.edge.id
  subnet_id = openstack_networking_subnet_v2.edge_v4.id
}
resource "openstack_networking_router_interface_v2" "edge_v6" {
  router_id = openstack_networking_router_v2.edge.id
  subnet_id = openstack_networking_subnet_v2.edge_v6.id
}

# --- One security group per role, default rules deleted everywhere ---
resource "openstack_networking_secgroup_v2" "edge" {
  name                 = "rout-edge"
  description          = "Edge: public 80/443+WireGuard in (v4+v6), provider egress, data/admin service ports out"
  delete_default_rules = true
}
resource "openstack_networking_secgroup_v2" "data" {
  name                 = "rout-data"
  description          = "Data: service ports from edge/admin, replication/etcd from data+witness, proxy+relay out only"
  delete_default_rules = true
}
resource "openstack_networking_secgroup_v2" "witness" {
  name                 = "rout-witness"
  description          = "etcd witness: etcd from data, relay out only"
  delete_default_rules = true
}
resource "openstack_networking_secgroup_v2" "admin" {
  name                 = "rout-admin"
  description          = "Admin: app port from edge only, PgBouncer to data, proxy+relay out only; no public listener"
  delete_default_rules = true
}

locals {
  public_ingress = { http = ["tcp", 80], https = ["tcp", 443], wireguard = ["udp", 51820] }
  internet_egress = {
    https   = ["tcp", 443]
    http    = ["tcp", 80]
    dns_udp = ["udp", 53]
    dns_tcp = ["tcp", 53]
    ntp     = ["udp", 123]
  }
  relay = { apt = ["tcp", 3142], dns_udp = ["udp", 53], dns_tcp = ["tcp", 53], ntp = ["udp", 123] }
}

# Edge public ingress, IPv4 and IPv6 parity (80/443/WireGuard). The
# admin hostname shares 443; its mTLS client-certificate gate is a TLS
# layer decision in infra/edge/Caddyfile, not a security-group rule.
#checkov:skip=CKV_OPENSTACK_2:Public edge must accept 80/443/WireGuard from the internet on both families; every other port and all egress stay default-deny, host nftables mirrors this.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_public_v4" {
  for_each          = local.public_ingress
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
#checkov:skip=CKV_OPENSTACK_2:IPv6 parity with the IPv4 public edge is binding (no IPv4-only fallback); same three ports, nothing else.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_public_v6" {
  for_each          = local.public_ingress
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
# ICMPv6 PMTUD/NDP must work or IPv6 breaks as random TLS failures.
# Neutron models ICMPv6 as protocol icmp + ethertype IPv6; the precise
# type list (1,2,3,4,133-136) is enforced in host nftables.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_icmpv6" {
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "icmp"
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_egress_icmpv6" {
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "icmp"
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}

# Edge ingress from internal roles: WAL proxy (data), relay (all).
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_proxy" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = var.egress_proxy_port
  port_range_max    = var.egress_proxy_port
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_proxy_admin" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = var.egress_proxy_port
  port_range_max    = var.egress_proxy_port
  remote_group_id   = openstack_networking_secgroup_v2.admin.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_relay_data" {
  for_each          = local.relay
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_relay_witness" {
  for_each          = local.relay
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.witness.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_relay_admin" {
  for_each          = local.relay
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.admin.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}

# Edge egress to the internet (providers/ACME/packages/alarm), both
# families. OpenStack cannot express hostnames; hostname allowlists
# live in the egress proxy and the app egress design. Residual risk is
# recorded in infra/README.md.
resource "openstack_networking_secgroup_rule_v2" "edge_egress_internet_v4" {
  for_each          = local.internet_egress
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_egress_internet_v6" {
  for_each          = local.internet_egress
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
# Edge egress to the data tier. Deliberately no etcd 2379/2380.
resource "openstack_networking_secgroup_rule_v2" "edge_egress_data" {
  for_each          = toset(["5432", "6432", "6380", "8008", "22"])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_egress_witness_ssh" {
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_group_id   = openstack_networking_secgroup_v2.witness.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
# Edge egress to admin: app port (Caddy upstream) + SSH jump only.
resource "openstack_networking_secgroup_rule_v2" "edge_egress_admin" {
  for_each          = toset(["3000", "22"])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.admin.id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}

# Data ingress: edge service ports, admin PgBouncer only, peer/witness etcd.
resource "openstack_networking_secgroup_rule_v2" "data_ingress_edge" {
  for_each          = toset(["5432", "6432", "6380", "8008", "22"])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_ingress_admin_pgbouncer" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 6432
  port_range_max    = 6432
  remote_group_id   = openstack_networking_secgroup_v2.admin.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_ingress_data" {
  for_each          = toset(["5432", "8008", "2379", "2380"])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_ingress_witness_etcd" {
  for_each          = toset(["2379", "2380"])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.witness.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
# Data egress: proxy+relay to edge, replication/etcd to peers, etcd to
# witness, PgBouncer replies are stateful. Nothing else, ever.
resource "openstack_networking_secgroup_rule_v2" "data_egress_edge" {
  for_each          = merge(local.relay, { proxy = ["tcp", var.egress_proxy_port] })
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_egress_data" {
  for_each          = toset(["5432", "8008", "2379", "2380"])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_egress_witness_etcd" {
  for_each          = toset(["2379", "2380"])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.witness.id
  security_group_id = openstack_networking_secgroup_v2.data.id
}
# Private-endpoint mode only (Q6 proof): scoped 443 to the endpoint.
resource "openstack_networking_secgroup_rule_v2" "data_egress_private_s3" {
  count             = var.wal_egress_mode == "private-endpoint" ? 1 : 0
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = var.s3_private_endpoint_cidr
  security_group_id = openstack_networking_secgroup_v2.data.id
}

# Witness: etcd + SSH jump in, etcd + relay out. Nothing else.
resource "openstack_networking_secgroup_rule_v2" "witness_ingress_data_etcd" {
  for_each          = toset(["2379", "2380"])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.witness.id
}
resource "openstack_networking_secgroup_rule_v2" "witness_ingress_edge_ssh" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.witness.id
}
resource "openstack_networking_secgroup_rule_v2" "witness_egress_data_etcd" {
  for_each          = toset(["2379", "2380"])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.witness.id
}
resource "openstack_networking_secgroup_rule_v2" "witness_egress_edge_relay" {
  for_each          = local.relay
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.witness.id
}

# Admin: reachable only from the edge (app port + SSH jump). The public
# app container, the public LB pool and the internet have no path here.
resource "openstack_networking_secgroup_rule_v2" "admin_ingress_edge" {
  for_each          = toset(["3000", "22"])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.admin.id
}
# Admin egress: PgBouncer (own rout_admin mTLS identity) + proxy/relay.
resource "openstack_networking_secgroup_rule_v2" "admin_egress_data_pgbouncer" {
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 6432
  port_range_max    = 6432
  remote_group_id   = openstack_networking_secgroup_v2.data.id
  security_group_id = openstack_networking_secgroup_v2.admin.id
}
resource "openstack_networking_secgroup_rule_v2" "admin_egress_edge" {
  for_each          = merge(local.relay, { proxy = ["tcp", var.egress_proxy_port] })
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = openstack_networking_secgroup_v2.admin.id
}

# --- Exit F: QUIC ingress, vault/mail groups, egress diode ---
# UDP 443 ingress exists only in dual-stack-udp443 mode, on both
# families together; the XDP filter drops it until the loader is
# told UDP is proven, so opening the group alone serves nothing.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_quic_v4" {
  count             = var.ipv6_mode == "dual-stack-udp443" ? 1 : 0
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "udp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
#checkov:skip=CKV_OPENSTACK_2:QUIC UDP 443 IPv6 parity with IPv4 is binding once UDP is proven; same single port, XDP-gated.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_quic_v6" {
  count             = var.ipv6_mode == "dual-stack-udp443" ? 1 : 0
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "udp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge.id
}

resource "openstack_networking_secgroup_v2" "vault" {
  count                = var.vault_enabled ? 1 : 0
  name                 = "rout-vault"
  description          = "Vault: OpenBao API from edge app only, Raft peers inside trio, diode+relay out only; admin has no path here"
  delete_default_rules = true
}
resource "openstack_networking_secgroup_v2" "mail" {
  count                = var.mail_enabled ? 1 : 0
  name                 = "rout-mail"
  description          = "Mail: Stalwart MX/submission/IMAPS in, SMTP out and diode only when enabled"
  delete_default_rules = true
}

locals {
  vault_group_id = var.vault_enabled ? openstack_networking_secgroup_v2.vault[0].id : ""
  mail_group_id  = var.mail_enabled ? openstack_networking_secgroup_v2.mail[0].id : ""
  diode_cidrs_v4 = [for cidr in var.object_storage_cidrs : cidr if !strcontains(cidr, ":")]
  diode_cidrs_v6 = [for cidr in var.object_storage_cidrs : cidr if strcontains(cidr, ":")]
}

# Vault ingress: API from edge (app) only, Raft/API from peers, SSH jump.
resource "openstack_networking_secgroup_rule_v2" "vault_ingress_edge" {
  for_each          = var.vault_enabled ? toset(["8200", "22"]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = local.vault_group_id
}
resource "openstack_networking_secgroup_rule_v2" "vault_ingress_peer" {
  for_each          = var.vault_enabled ? toset(["8200", "8201"]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = local.vault_group_id
  security_group_id = local.vault_group_id
}
resource "openstack_networking_secgroup_rule_v2" "vault_egress_peer" {
  for_each          = var.vault_enabled ? toset(["8200", "8201"]) : toset([])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = local.vault_group_id
  security_group_id = local.vault_group_id
}
resource "openstack_networking_secgroup_rule_v2" "vault_egress_edge_relay" {
  for_each          = var.vault_enabled ? local.relay : {}
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = local.vault_group_id
}
# Edge egress to vault API + SSH jump, and to mail submission.
resource "openstack_networking_secgroup_rule_v2" "edge_egress_vault" {
  for_each          = var.vault_enabled ? toset(["8200", "22"]) : toset([])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = local.vault_group_id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_egress_mail" {
  for_each          = var.mail_enabled ? toset(["587", "22"]) : toset([])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = local.mail_group_id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
# Edge ingress relay/proxy from vault and mail nodes.
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_relay_vault" {
  for_each          = var.vault_enabled ? local.relay : {}
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = local.vault_group_id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}
resource "openstack_networking_secgroup_rule_v2" "edge_ingress_relay_mail" {
  for_each          = var.mail_enabled ? local.relay : {}
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = local.mail_group_id
  security_group_id = openstack_networking_secgroup_v2.edge.id
}

# Mail public ingress: submission/IMAPS always with the mail node,
# MX port 25 only when mail_port25_enabled proves the dc4-a answer.
#checkov:skip=CKV_OPENSTACK_2:Mail node must accept submission/IMAPS (and MX when enabled) from the internet on both families; every other port and all egress stay default-deny.
resource "openstack_networking_secgroup_rule_v2" "mail_ingress_public_v4" {
  for_each          = var.mail_enabled ? toset(var.mail_port25_enabled ? ["25", "465", "587", "993"] : ["465", "587", "993"]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = local.mail_group_id
}
#checkov:skip=CKV_OPENSTACK_2:Mail IPv6 parity with IPv4 is binding; same ports, nothing else.
resource "openstack_networking_secgroup_rule_v2" "mail_ingress_public_v6" {
  for_each          = var.mail_enabled ? toset(var.mail_port25_enabled ? ["25", "465", "587", "993"] : ["465", "587", "993"]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "::/0"
  security_group_id = local.mail_group_id
}
resource "openstack_networking_secgroup_rule_v2" "mail_ingress_edge" {
  for_each          = var.mail_enabled ? toset(["587", "22"]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = local.mail_group_id
}
resource "openstack_networking_secgroup_rule_v2" "mail_egress_edge_relay" {
  for_each          = var.mail_enabled ? local.relay : {}
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_group_id   = openstack_networking_secgroup_v2.edge.id
  security_group_id = local.mail_group_id
}
# Outbound SMTP delivery only with port 25 proven; both families.
resource "openstack_networking_secgroup_rule_v2" "mail_egress_smtp_v4" {
  count             = var.mail_port25_enabled ? 1 : 0
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 25
  port_range_max    = 25
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = local.mail_group_id
}
resource "openstack_networking_secgroup_rule_v2" "mail_egress_smtp_v6" {
  count             = var.mail_port25_enabled ? 1 : 0
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = 25
  port_range_max    = 25
  remote_ip_prefix  = "::/0"
  security_group_id = local.mail_group_id
}

# Egress diode: data, vault and mail may reach TCP/443 on the pinned
# object-storage CIDRs and nothing else. Empty CIDR list creates no
# rule at all (diode closed). Object Storage is publicly reachable
# only from dc4-a, so these are public CIDRs from the ticket answer.
# App-net has no router, so the enforcement point is the edge egress
# proxy (FQDN allowlist plus the rendered diode sets in its forward
# chain); these group rules are the second wall for any future
# routed path and must never be widened to make routing "work".
# TLS verification and the bucket policy stay mandatory on top.
resource "openstack_networking_secgroup_rule_v2" "data_egress_diode_v4" {
  for_each          = toset(local.diode_cidrs_v4)
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "data_egress_diode_v6" {
  for_each          = toset(local.diode_cidrs_v6)
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = openstack_networking_secgroup_v2.data.id
}
resource "openstack_networking_secgroup_rule_v2" "vault_egress_diode_v4" {
  for_each          = var.vault_enabled ? toset(local.diode_cidrs_v4) : toset([])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = local.vault_group_id
}
resource "openstack_networking_secgroup_rule_v2" "vault_egress_diode_v6" {
  for_each          = var.vault_enabled ? toset(local.diode_cidrs_v6) : toset([])
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = local.vault_group_id
}
resource "openstack_networking_secgroup_rule_v2" "mail_egress_diode_v4" {
  for_each          = var.mail_enabled ? toset(local.diode_cidrs_v4) : toset([])
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = local.mail_group_id
}
resource "openstack_networking_secgroup_rule_v2" "mail_egress_diode_v6" {
  for_each          = var.mail_enabled ? toset(local.diode_cidrs_v6) : toset([])
  direction         = "egress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.value
  security_group_id = local.mail_group_id
}
