# ROUT / Delplanche — rout-prod-edge: stateless dual-stack edge, 1|2 nodes.
# DECLARATIVE ONLY in this block. apply_enabled=false => count 0 everywhere.

locals {
  enabled = var.apply_enabled ? 1 : 0
  nodes   = var.apply_enabled ? var.edge_node_count : 0
  # ICMPv6 types that MUST pass for a working dual-stack edge:
  # 133 RS, 134 RA, 135 NS, 136 NA (ND), 1 dest-unreach, 2 packet-too-big
  # (PMTUD), 3 time-exceeded, 4 parameter-problem, 128 echo-request.
  icmpv6_types = [1, 2, 3, 4, 128, 133, 134, 135, 136]
  # ICMPv4: 3 dest-unreach (incl. frag-needed / PMTUD), 11 time-exceeded,
  # 8 echo-request. Redirects (5) deliberately absent.
  icmpv4_types = [3, 8, 11]
}

# Launch guard: apply cannot take effect without the typed bundle SHA
# confirmation and fully-specified gate inputs. Fail-closed.
resource "terraform_data" "launch_guard" {
  count = local.enabled
  lifecycle {
    precondition {
      condition = (
        length(var.launch_confirm_sha256) == 64 &&
        var.launch_confirm_sha256 == var.bundle_sha256 &&
        length(var.region) > 0 &&
        length(var.image_name) > 0 &&
        length(var.external_network_name) > 0 &&
        length(var.dns_resolver_v4) > 0 &&
        length(var.dns_resolver_v6) > 0
      )
      error_message = "Launch gate incomplete: typed SHA confirmation must equal bundle_sha256 and region/image/external-network/resolvers must be set."
    }
  }
}

resource "openstack_networking_network_v2" "edge" {
  count                 = local.enabled
  name                  = "rout-prod-edge-net"
  admin_state_up        = true
  port_security_enabled = true # anti-spoofing invariant, never disabled
}

resource "openstack_networking_subnet_v2" "v4" {
  count           = local.enabled
  name            = "rout-prod-edge-v4"
  network_id      = openstack_networking_network_v2.edge[0].id
  cidr            = var.network_cidr_v4
  ip_version      = 4
  enable_dhcp     = true
  dns_nameservers = [var.dns_resolver_v4] # designated resolver only
}

resource "openstack_networking_subnet_v2" "v6" {
  count           = local.enabled
  name            = "rout-prod-edge-v6"
  network_id      = openstack_networking_network_v2.edge[0].id
  cidr            = var.network_cidr_v6
  ip_version      = 6
  enable_dhcp     = true
  dns_nameservers = [var.dns_resolver_v6]
  # Fail-closed v6: no RA/SLAAC surprises from tenants; addressing is
  # DHCPv6-managed and the host nftables ND rules are explicit.
  ipv6_address_mode = "dhcpv6-stateful"
  ipv6_ra_mode      = "dhcpv6-stateful"
}

resource "openstack_networking_router_v2" "edge" {
  count               = local.enabled
  name                = "rout-prod-edge-router"
  admin_state_up      = true
  external_network_id = data.openstack_networking_network_v2.external[0].id
}

resource "openstack_networking_router_interface_v2" "v4" {
  count     = local.enabled
  router_id = openstack_networking_router_v2.edge[0].id
  subnet_id = openstack_networking_subnet_v2.v4[0].id
}

resource "openstack_networking_router_interface_v2" "v6" {
  count     = local.enabled
  router_id = openstack_networking_router_v2.edge[0].id
  subnet_id = openstack_networking_subnet_v2.v6[0].id
}

resource "openstack_networking_secgroup_v2" "edge" {
  count                = local.enabled
  name                 = "sg-edge"
  description          = "ROUT edge default-deny; 80/443 tcp + 443 udp + ICMP/ICMPv6 ND+PMTUD only. Zero-SSH."
  delete_default_rules = true
}

resource "openstack_networking_secgroup_rule_v2" "tcp_public" {
  for_each          = var.apply_enabled ? toset(["80-v4", "80-v6", "443-v4", "443-v6"]) : toset([])
  direction         = "ingress"
  ethertype         = endswith(each.key, "v6") ? "IPv6" : "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(split("-", each.key)[0])
  port_range_max    = tonumber(split("-", each.key)[0])
  remote_ip_prefix  = endswith(each.key, "v6") ? "::/0" : "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge[0].id
}

resource "openstack_networking_secgroup_rule_v2" "udp443_public" {
  for_each          = var.apply_enabled ? toset(["v4", "v6"]) : toset([])
  direction         = "ingress"
  ethertype         = each.key == "v6" ? "IPv6" : "IPv4"
  protocol          = "udp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = each.key == "v6" ? "::/0" : "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge[0].id
}

# Neutron icmp: port_range_min = type, port_range_max = code (-1 = any).
resource "openstack_networking_secgroup_rule_v2" "icmpv6" {
  for_each          = var.apply_enabled ? toset([for t in local.icmpv6_types : tostring(t)]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "ipv6-icmp"
  port_range_min    = tonumber(each.key)
  port_range_max    = -1
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.edge[0].id
}

resource "openstack_networking_secgroup_rule_v2" "icmpv4" {
  for_each          = var.apply_enabled ? toset([for t in local.icmpv4_types : tostring(t)]) : toset([])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "icmp"
  port_range_min    = tonumber(each.key)
  port_range_max    = -1
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.edge[0].id
}

# Egress: no blanket allow is declared here. Neutron default egress rules
# are deleted with the group; egress rules (resolver, ACME, NTP, bundle
# origin) are materialised at the apply gate as remote-prefix rules and
# mirrored fail-closed in nftables/edge.nft output chain. Metadata
# 169.254.169.254 is never a permitted remote.

resource "openstack_compute_servergroup_v2" "anti_affinity" {
  count    = var.apply_enabled && var.edge_node_count == 2 ? 1 : 0
  name     = "rout-prod-edge-anti-affinity"
  policies = ["anti-affinity"]
}

resource "openstack_networking_port_v2" "edge" {
  count              = local.nodes
  name               = "edge-${count.index + 1}-port"
  network_id         = openstack_networking_network_v2.edge[0].id
  admin_state_up     = true
  security_group_ids = [openstack_networking_secgroup_v2.edge[0].id]
  fixed_ip {
    subnet_id = openstack_networking_subnet_v2.v4[0].id
  }
  fixed_ip {
    subnet_id = openstack_networking_subnet_v2.v6[0].id
  }
}

resource "openstack_networking_floatingip_v2" "edge" {
  count = local.nodes
  pool  = var.external_network_name
}

resource "openstack_networking_floatingip_associate_v2" "edge" {
  count       = local.nodes
  floating_ip = openstack_networking_floatingip_v2.edge[count.index].address
  port_id     = openstack_networking_port_v2.edge[count.index].id
}

resource "openstack_compute_instance_v2" "edge" {
  count     = local.nodes
  name      = "edge-${count.index + 1}"
  image_id  = data.openstack_images_image_v2.edge[0].id
  flavor_id = data.openstack_compute_flavor_v2.edge[0].id
  # No key_pair anywhere: zero-SSH by construction.
  security_groups = [openstack_networking_secgroup_v2.edge[0].id]
  network {
    port = openstack_networking_port_v2.edge[count.index].id
  }
  dynamic "scheduler_hints" {
    for_each = var.edge_node_count == 2 ? [1] : []
    content {
      group = openstack_compute_servergroup_v2.anti_affinity[0].id
    }
  }
  user_data = templatefile("${path.module}/../cloud-init/edge.yaml.tftpl", {
    hostname       = "edge-${count.index + 1}"
    project_name   = var.project_name
    site_domain    = var.site_domain
    bundle_sha256  = var.bundle_sha256
    acme_staging   = var.acme_staging
    nftables_rules = file("${path.module}/../nftables/edge.nft")
    caddyfile      = file("${path.module}/../caddy/Caddyfile")
  })
  metadata = {
    project = var.project_name
    role    = "edge"
    bundle  = var.bundle_sha256
  }
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = var.flavor_ram_mib <= 8192
      error_message = "Hard ceiling: edge node RAM must be <= 8192 MiB."
    }
  }
}
