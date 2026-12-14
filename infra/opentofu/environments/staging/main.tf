# ROUT Phase 5 staging composition (Infomaniak Public Cloud, Geneva).
# Exit-ready, not applied: ticket INK-WZY-83648-794 (quota, Octavia
# dual-stack/UDP, RPKI, private S3) is pending, and the required
# variables below make an apply without its answers impossible.
# Nothing in this directory changes live DNS, Vercel or Neon.
locals {
  node_hosts = join("\n", [
    "10.10.2.11 rout-edge-1 rout-edge-1.app.internal",
    "10.10.2.12 rout-edge-2 rout-edge-2.app.internal",
    "10.10.2.21 rout-data-1 rout-data-1.app.internal",
    "10.10.2.22 rout-data-2 rout-data-2.app.internal",
    "10.10.2.31 rout-witness-1 rout-witness-1.app.internal",
    "10.10.2.41 rout-admin-1 rout-admin-1.app.internal",
    "10.10.2.42 rout-admin-2 rout-admin-2.app.internal",
    "10.10.3.21 rout-data-1.data.internal",
    "10.10.3.22 rout-data-2.data.internal",
  ])
  nodes = {
    "edge-1"    = { role = "edge", app_ip = "10.10.2.11", data_ip = "", wg_address = "10.77.0.11/24" }
    "edge-2"    = { role = "edge", app_ip = "10.10.2.12", data_ip = "", wg_address = "10.77.0.12/24" }
    "data-1"    = { role = "data", app_ip = "10.10.2.21", data_ip = "10.10.3.21", wg_address = "" }
    "data-2"    = { role = "data", app_ip = "10.10.2.22", data_ip = "10.10.3.22", wg_address = "" }
    "witness-1" = { role = "witness", app_ip = "10.10.2.31", data_ip = "", wg_address = "" }
    "admin-1"   = { role = "admin", app_ip = "10.10.2.41", data_ip = "", wg_address = "" }
    "admin-2"   = { role = "admin", app_ip = "10.10.2.42", data_ip = "", wg_address = "" }
  }
  user_data = {
    for name, node in local.nodes : name => templatefile(
      "${path.module}/../../../host/cloud-init.yaml.tftpl",
      {
        role                  = node.role
        node_name             = "rout-${name}"
        node_app_ip           = node.app_ip
        node_data_ip          = node.data_ip
        node_hosts            = local.node_hosts
        wireguard_admin_cidr  = var.wireguard_admin_cidr
        wireguard_address     = node.wg_address
        wireguard_peer_pubkey = node.role == "edge" ? var.wireguard_admin_public_key : ""
        environment           = var.environment
      }
    )
  }
}

module "network" {
  source = "../../modules/network"

  external_network_name    = var.external_network_name
  edge_ipv6_cidr           = var.edge_ipv6_cidr
  ipv6_ra_mode             = var.ipv6_ra_mode
  ipv6_address_mode        = var.ipv6_address_mode
  wal_egress_mode          = var.wal_egress_mode
  s3_private_endpoint_cidr = var.s3_private_endpoint_cidr
}

module "compute" {
  source = "../../modules/compute"

  edge_network_id      = module.network.edge_network_id
  app_network_id       = module.network.app_network_id
  data_network_id      = module.network.data_network_id
  security_group_names = module.network.security_group_names
  key_pair_name        = var.key_pair_name
  user_data            = local.user_data
  metadata = merge(var.tags, {
    environment   = var.environment
    account_label = var.account_label
  })
}

module "edge" {
  source = "../../modules/edge"

  mode               = var.dual_stack_mode
  q7_evidence_ref    = var.q7_evidence_ref
  edge_network_id    = module.network.edge_network_id
  edge_subnet_v4_id  = module.network.edge_subnet_v4_id
  edge_subnet_v6_id  = module.network.edge_subnet_v6_id
  edge_instance_ids  = module.compute.edge_instance_ids
  edge_member_ips_v4 = module.compute.edge_edge_ips
  floating_ipv4_pool = var.floating_ipv4_pool
  floating_ipv6_pool = var.floating_ipv6_pool
}

module "storage" {
  source = "../../modules/storage"

  backup_bucket_name = var.backup_bucket_name
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
