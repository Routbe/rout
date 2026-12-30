# ROUT / Delplanche — per-project Neutron network, dual-stack, fail-closed v6.
variable "name" { type = string }
variable "cidr_v4" { type = string }
variable "cidr_v6" { type = string }
variable "public" { type = bool }

resource "openstack_networking_network_v2" "this" {
  name           = var.name
  admin_state_up = true
  # Port security stays ON: anti-spoofing is a Neutron invariant, never disabled.
  port_security_enabled = true
}

resource "openstack_networking_subnet_v2" "v4" {
  name            = "${var.name}-v4"
  network_id      = openstack_networking_network_v2.this.id
  cidr            = var.cidr_v4
  ip_version      = 4
  enable_dhcp     = true
  # DNS only to the designated resolver (set at apply gate); no public fallback.
  dns_nameservers = []
}

resource "openstack_networking_subnet_v2" "v6" {
  name            = "${var.name}-v6"
  network_id      = openstack_networking_network_v2.this.id
  cidr            = var.cidr_v6
  ip_version      = 6
  enable_dhcp     = true
  dns_nameservers = []
}

# Router/floating-IP resources exist only for public projects (edge, mail)
# and are added at the apply gate once the external network ID is known.
# Private projects (core/admin/post/connectors/worm) get NO router:
# no default route to the internet, egress only via declared upstreams.

output "network_id" { value = openstack_networking_network_v2.this.id }
output "public" { value = var.public }
