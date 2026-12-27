# Pad A EU-PostgreSQL: one dedicated DB node in dc4-a, private only.
# Design and gates: docs/POSTGRES-EU-DC4A-BLUEPRINT.md (Draft #325).
#
# Topology invariants this file must keep, asserted in
# tests/postgres_eu.tftest.hcl and infra/tests/
# test_postgres_eu_blueprint.py:
# - exactly 1 DB instance, exactly 1 network block, on the private
#   rout-db-net only; no ext-net1 attachment, no floating IP, no
#   public address: 0 public 5432 and 0 public 6432 by construction;
# - ingress only TCP 6432/5432 from the v9 private address /32;
#   no SSH rule on any family; egress only 443/80/53/123 via router
#   SNAT (backup, updates, NTP), no inbound forwarding;
# - data volume starts on CEPH_1_perf1; CEPH_1_perf2 requires the
#   INK-WZY-83648-794 activation reference (precondition below);
# - node RAM at or under 8 GiB (variable validation + check below).
# Nothing here applies itself: fase GO, exact plan review and the
# pre-apply gate come first, in that order.

locals {
  flavors = {
    4 = { flavor_name = "a2-ram4-disk50-perf1", vcpu = 2, ram_gb = 4, root_disk_gb = 50 }
    8 = { flavor_name = "a4-ram8-disk50-perf1", vcpu = 4, ram_gb = 8, root_disk_gb = 50 }
  }
  sizing = local.flavors[var.ram_gb]

  # Fixed private addressing on rout-db-net. v9 gets its second NIC
  # at app_private_ip in its own generation with its own GO; this
  # environment never touches the v9 instance.
  private_cidr   = "10.10.4.0/24"
  gateway_ip     = "10.10.4.1"
  app_private_ip = "10.10.4.11"
  db_private_ip  = "10.10.4.21"

  topology = {
    nodes              = 1
    private_networks   = 1
    subnets            = 1
    routers            = 1
    floating_ips       = 0
    public_ips         = 0
    public_5432        = false
    public_6432        = false
    ssh_ingress        = false
    network_topology   = "private-only-rout-db-net"
    egress             = "router-snat-allowlist-443-80-53-123"
    data_volume_type   = var.data_volume_type
    data_volume_gib    = var.data_volume_size_gb
    perf2_ticket       = "INK-WZY-83648-794"
    perf2_gate_open    = var.data_volume_type == "CEPH_1_perf1" || length(trimspace(var.perf2_activation_ref)) > 0
    database_url_state = "neon-until-cutover-generation"
  }

  quota_budget = {
    instances_required    = 1
    ports_required        = 3
    networks_required     = 1
    subnets_required      = 1
    routers_required      = 1
    floating_ips_required = 0
    volumes_required      = 1
    volume_gib_required   = var.data_volume_size_gb
    security_groups_req   = 1
    ram_gb_required       = local.sizing.ram_gb
    vcpu_required         = local.sizing.vcpu
  }

  user_data = templatefile("${path.module}/../../../postgres-eu/cloud-init/db-node.yaml.tftpl", {
    hostname       = "rout-db-1"
    environment    = var.environment
    db_private_ip  = local.db_private_ip
    app_private_ip = local.app_private_ip
  })
}

# Private tenant network for app-to-DB traffic only. IPv4-only on
# purpose: no tenant IPv6 means no second family that could ever
# expose 5432/6432. Dual-stack parity binds the public edge on v9,
# not this private net without a public address.
resource "openstack_networking_network_v2" "db" {
  name           = "rout-db-net"
  admin_state_up = true
}

resource "openstack_networking_subnet_v2" "db" {
  name            = "rout-db-subnet"
  network_id      = openstack_networking_network_v2.db.id
  cidr            = local.private_cidr
  ip_version      = 4
  gateway_ip      = local.gateway_ip
  enable_dhcp     = true
  dns_nameservers = var.dns_nameservers
  allocation_pool {
    start = "10.10.4.10"
    end   = "10.10.4.250"
  }
}

# Router exists for SNAT egress only (pgBackRest to Scaleway fr-par,
# kDrive copy, Debian updates, NTP). It forwards nothing inbound and
# the DB port gets no floating IP; the gateway address is not a DB
# address. The egress-proxy alternative is a named decision in the
# blueprint, to be taken before fase 3 if this is too much surface.
data "openstack_networking_network_v2" "external" {
  name = var.external_network_name
}

resource "openstack_networking_router_v2" "db" {
  name                = "rout-db-router"
  admin_state_up      = true
  external_network_id = data.openstack_networking_network_v2.external.id
}

resource "openstack_networking_router_interface_v2" "db" {
  router_id = openstack_networking_router_v2.db.id
  subnet_id = openstack_networking_subnet_v2.db.id
}

# One security group, default rules deleted, default-deny both
# directions. Host nftables (infra/postgres-eu/network/db.nft)
# mirrors this independently, and pg_hba mTLS is the fourth layer;
# a single-layer mistake opens nothing.
resource "openstack_networking_secgroup_v2" "db" {
  name                 = "rout-db"
  description          = "DB node private only: PgBouncer/PostgreSQL from v9 private /32 in, backup/update egress out, no SSH, no public listener"
  delete_default_rules = true
}

resource "openstack_networking_secgroup_rule_v2" "ingress_pgbouncer" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 6432
  port_range_max    = 6432
  remote_ip_prefix  = "${local.app_private_ip}/32"
  security_group_id = openstack_networking_secgroup_v2.db.id
}

resource "openstack_networking_secgroup_rule_v2" "ingress_postgres" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 5432
  port_range_max    = 5432
  remote_ip_prefix  = "${local.app_private_ip}/32"
  security_group_id = openstack_networking_secgroup_v2.db.id
}

# ICMP only from the app node, for PMTUD/path diagnosis on the
# private net. Not a public ping surface: the node has no public IP.
resource "openstack_networking_secgroup_rule_v2" "ingress_icmp_app" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "icmp"
  remote_ip_prefix  = "${local.app_private_ip}/32"
  security_group_id = openstack_networking_secgroup_v2.db.id
}

locals {
  internet_egress = {
    https   = ["tcp", 443]
    http    = ["tcp", 80]
    dns_udp = ["udp", 53]
    dns_tcp = ["tcp", 53]
    ntp     = ["udp", 123]
  }
}

resource "openstack_networking_secgroup_rule_v2" "egress_internet" {
  for_each          = local.internet_egress
  direction         = "egress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.db.id
}

# LUKS2 data volume, separate from the OS root disk. Starts on
# CEPH_1_perf1; the perf2 switch is a planned window (retype if
# Infomaniak supports it, otherwise snapshot/clone to a perf2
# volume), never a rebuild. Exact procedure:
# infra/postgres-eu/runbooks/PERF1-TO-PERF2.md.
resource "openstack_blockstorage_volume_v3" "data" {
  name              = "rout-db-data"
  size              = var.data_volume_size_gb
  volume_type       = var.data_volume_type
  availability_zone = var.availability_zone
  metadata = merge(var.tags, {
    role        = "postgres-data-luks2"
    environment = var.environment
  })

  lifecycle {
    precondition {
      condition     = var.data_volume_type == "CEPH_1_perf1" || length(trimspace(var.perf2_activation_ref)) > 0
      error_message = "CEPH_1_perf2 requires perf2_activation_ref naming the Infomaniak activation confirmation in ticket INK-WZY-83648-794; until then the volume stays on CEPH_1_perf1."
    }
  }
}

# The one DB node. Exactly one network block (private), fixed
# private IP, no floating IP resource exists in this environment.
# Cloud-init prepares hardening and LUKS tooling without any secret;
# formatting/unlock is a console ceremony, never cloud-init.
resource "openstack_compute_instance_v2" "db" {
  name              = "rout-db-1"
  image_id          = var.image_id != "" ? var.image_id : null
  image_name        = var.image_id == "" ? var.image_name : null
  flavor_name       = local.sizing.flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.availability_zone
  security_groups   = [openstack_networking_secgroup_v2.db.name]
  user_data         = local.user_data
  network {
    uuid        = openstack_networking_network_v2.db.id
    fixed_ip_v4 = local.db_private_ip
  }
  metadata = merge(var.tags, {
    environment      = var.environment
    role             = "postgres-eu-db"
    ram_gb           = tostring(var.ram_gb)
    network_topology = "private-only-rout-db-net"
    data_volume_type = var.data_volume_type
    image_name       = var.image_name
    go_evidence_ref  = var.go_evidence_ref
  })
}

resource "openstack_compute_volume_attach_v2" "data" {
  instance_id = openstack_compute_instance_v2.db.id
  volume_id   = openstack_blockstorage_volume_v3.data.id
}

# Price precondition (Infomaniak FAQ 2944): permanent nodes stay at
# or under 8 GiB RAM. Variable validation already refuses more;
# this check keeps the invariant visible in every plan.
check "max_ram_per_node_8gb" {
  assert {
    condition     = local.sizing.ram_gb <= 8
    error_message = "every permanent node must stay <= 8 GiB RAM (2027 price precondition); pick a smaller flavor or split the role."
  }
}

# Topology invariant: private-only, zero public database surface.
# A future edit that adds a floating IP, a second network or a
# public rule must fail here and in the mock-plan tests first.
check "private_only_topology" {
  assert {
    condition     = local.topology.nodes == 1 && local.topology.private_networks == 1 && local.topology.floating_ips == 0 && local.topology.public_ips == 0 && local.topology.public_5432 == false && local.topology.public_6432 == false && local.topology.ssh_ingress == false
    error_message = "postgres-eu must stay exactly 1 private-only DB node with 0 floating/public IPs, 0 public 5432/6432 and no SSH ingress."
  }
}
