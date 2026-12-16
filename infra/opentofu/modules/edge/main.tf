# HA public edge, native dual-stack, no IPv4-only fallback.
#
# Provider reality (verified against the openstack 3.5.1 schema):
# openstack_lb_loadbalancer_v2 has no additional_vips argument, so a
# single dual-stack Octavia VIP cannot be expressed. The two shapes:
#
# octavia   Paired load balancers: one IPv4 VIP + one IPv6 VIP, each
#           with 80/443 TCP listeners, pools over both edge nodes and
#           a floating IP per family. DNS publishes the A+AAAA pair;
#           the cutover verifier removes/blocks the pair together.
#           Cross-family members (IPv6 VIP, IPv4 members) and health
#           checks over IPv6 are Q7 proof items, hence the mandatory
#           q7_evidence_ref variable.
# own-edge  No Octavia on the public path: each edge node gets its own
#           floating IPv4 AND IPv6, Caddy binds both families, DNS
#           returns both A and both AAAA records and the health gate
#           removes a failed node's pair together.
#
# TLS terminates at Caddy on the edge nodes in both shapes (TCP
# passthrough), so the admin mTLS client-certificate gate and the
# public certificate profile are identical per family. HTTP/3 stays
# off until UDP is proven on both families.
locals {
  octavia  = var.mode == "octavia"
  own_edge = var.mode == "own-edge"
  # Active-active publishes one floating pair per node; the two
  # single-VIP shapes (VRRP, FIP-API move) publish one pair total,
  # initially associated with node 1. Moving it is a runtime action
  # (VRRP election or Neutron API call by the health controller),
  # never a tofu apply during an incident.
  edge_fip_count = var.failover_mode == "dns-active-active" ? 2 : 1
  # Recorded in outputs so a plan reviewer sees the proof reference
  # next to every public address this module would create.
  q7_evidence_ref = var.q7_evidence_ref
}

# --- Shape A: paired Octavia load balancers ---
resource "openstack_lb_loadbalancer_v2" "edge_v4" {
  count         = local.octavia ? 1 : 0
  name          = "rout-edge-lb-v4"
  vip_subnet_id = var.edge_subnet_v4_id
}
resource "openstack_lb_loadbalancer_v2" "edge_v6" {
  count         = local.octavia ? 1 : 0
  name          = "rout-edge-lb-v6"
  vip_subnet_id = var.edge_subnet_v6_id
}
resource "openstack_networking_floatingip_v2" "lb_v4" {
  count = local.octavia ? 1 : 0
  pool  = var.floating_ipv4_pool
}
resource "openstack_networking_floatingip_v2" "lb_v6" {
  count = local.octavia ? 1 : 0
  pool  = var.floating_ipv6_pool
}
resource "openstack_networking_floatingip_associate_v2" "lb_v4" {
  count       = local.octavia ? 1 : 0
  floating_ip = openstack_networking_floatingip_v2.lb_v4[0].address
  port_id     = openstack_lb_loadbalancer_v2.edge_v4[0].vip_port_id
}
resource "openstack_networking_floatingip_associate_v2" "lb_v6" {
  count       = local.octavia ? 1 : 0
  floating_ip = openstack_networking_floatingip_v2.lb_v6[0].address
  port_id     = openstack_lb_loadbalancer_v2.edge_v6[0].vip_port_id
}

locals {
  lb_ids = local.octavia ? {
    v4 = openstack_lb_loadbalancer_v2.edge_v4[0].id
    v6 = openstack_lb_loadbalancer_v2.edge_v6[0].id
  } : {}
  listeners = local.octavia ? {
    v4_https = { lb = "v4", port = 443 }
    v4_http  = { lb = "v4", port = 80 }
    v6_https = { lb = "v6", port = 443 }
    v6_http  = { lb = "v6", port = 80 }
  } : {}
}
resource "openstack_lb_listener_v2" "edge" {
  for_each        = local.listeners
  name            = replace(each.key, "_", "-")
  protocol        = "TCP"
  protocol_port   = each.value.port
  loadbalancer_id = local.lb_ids[each.value.lb]
}
resource "openstack_lb_pool_v2" "edge" {
  for_each    = local.listeners
  name        = "edge-${replace(each.key, "_", "-")}"
  protocol    = "TCP"
  lb_method   = "ROUND_ROBIN"
  listener_id = openstack_lb_listener_v2.edge[each.key].id
}
resource "openstack_lb_member_v2" "edge" {
  for_each = local.octavia ? {
    for pair in setproduct(keys(local.listeners), range(2)) :
    "${pair[0]}-${pair[1]}" => { listener = pair[0], index = pair[1] }
  } : {}
  pool_id       = openstack_lb_pool_v2.edge[each.value.listener].id
  address       = var.edge_member_ips_v4[each.value.index]
  protocol_port = local.listeners[each.value.listener].port
  subnet_id     = var.edge_subnet_v4_id
}
resource "openstack_lb_monitor_v2" "edge_https" {
  for_each    = local.octavia ? toset(["v4_https", "v6_https"]) : toset([])
  name        = "edge-${replace(each.key, "_", "-")}-health"
  pool_id     = openstack_lb_pool_v2.edge[each.key].id
  type        = "TCP"
  delay       = 5
  timeout     = 3
  max_retries = 3
}

# --- Shape B: own HA edge, floating IPv4+IPv6 per edge node ---
data "openstack_networking_port_v2" "edge_public" {
  count      = local.own_edge ? local.edge_fip_count : 0
  device_id  = var.edge_instance_ids[count.index]
  network_id = var.edge_network_id
}
resource "openstack_networking_floatingip_v2" "node_v4" {
  count = local.own_edge ? local.edge_fip_count : 0
  pool  = var.floating_ipv4_pool
}
resource "openstack_networking_floatingip_v2" "node_v6" {
  count = local.own_edge ? local.edge_fip_count : 0
  pool  = var.floating_ipv6_pool
}
resource "openstack_networking_floatingip_associate_v2" "node_v4" {
  count       = local.own_edge ? local.edge_fip_count : 0
  floating_ip = openstack_networking_floatingip_v2.node_v4[count.index].address
  port_id     = data.openstack_networking_port_v2.edge_public[count.index].id
}
resource "openstack_networking_floatingip_associate_v2" "node_v6" {
  count       = local.own_edge ? local.edge_fip_count : 0
  floating_ip = openstack_networking_floatingip_v2.node_v6[count.index].address
  port_id     = data.openstack_networking_port_v2.edge_public[count.index].id
}
