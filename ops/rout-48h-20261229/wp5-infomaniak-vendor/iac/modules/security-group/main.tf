# ROUT / Delplanche — Neutron SG, default deny; public ports only where declared.
variable "name" { type = string }
variable "public_tcp_ports" { type = list(number) }
variable "public_udp_ports" { type = list(number) }

resource "openstack_networking_secgroup_v2" "this" {
  name                 = var.name
  description          = "ROUT default-deny; see iac/network/security-groups.yaml"
  delete_default_rules = true
}

# Public ingress, dual-stack. 0.0.0.0/0 and ::/0 appear ONLY here and only
# for ports the inventory declares public (edge 80/443, mail 25/465/587/993).
resource "openstack_networking_secgroup_rule_v2" "public_tcp_v4" {
  for_each          = toset([for p in var.public_tcp_ports : tostring(p)])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.this.id
}

resource "openstack_networking_secgroup_rule_v2" "public_tcp_v6" {
  for_each          = toset([for p in var.public_tcp_ports : tostring(p)])
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "tcp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.this.id
}

resource "openstack_networking_secgroup_rule_v2" "public_udp_v4" {
  for_each          = toset([for p in var.public_udp_ports : tostring(p)])
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "udp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.this.id
}

resource "openstack_networking_secgroup_rule_v2" "public_udp_v6" {
  for_each          = toset([for p in var.public_udp_ports : tostring(p)])
  direction         = "ingress"
  ethertype         = "IPv6"
  protocol          = "udp"
  port_range_min    = tonumber(each.value)
  port_range_max    = tonumber(each.value)
  remote_ip_prefix  = "::/0"
  security_group_id = openstack_networking_secgroup_v2.this.id
}

# Egress: no blanket allow. Declared egress per group lives in
# iac/network/security-groups.yaml and is materialised at apply time as
# remote-group / FQDN-proxy rules. Metadata 169.254.169.254 is never a
# permitted remote (SSRF), enforced again in nftables + app policy.

output "security_group_id" { value = openstack_networking_secgroup_v2.this.id }
