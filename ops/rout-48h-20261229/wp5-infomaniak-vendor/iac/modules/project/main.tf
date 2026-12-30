# ROUT / Delplanche — one project = one network + one SG + its nodes.
# No cross-project references exist in this module by construction:
# inter-project traffic is declared as SG remote-group names in
# iac/network/security-groups.yaml and realised at apply time only
# through the edge / explicit mTLS upstreams, never shared networks.
module "network" {
  source      = "../network"
  name        = "${var.project_name}-net"
  cidr_v4     = var.network_cidr_v4
  cidr_v6     = var.network_cidr_v6
  public      = length(var.public_tcp_ports) + length(var.public_udp_ports) > 0
}

module "security_group" {
  source           = "../security-group"
  name             = "sg-${var.role}"
  public_tcp_ports = var.public_tcp_ports
  public_udp_ports = var.public_udp_ports
}

module "compute" {
  source            = "../compute"
  project_name      = var.project_name
  role              = var.role
  image_id          = var.image_id
  nodes             = var.nodes
  network_id        = module.network.network_id
  security_group_id = module.security_group.security_group_id
}
