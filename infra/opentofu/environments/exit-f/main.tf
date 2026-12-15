# ROUT Exit F target composition (Infomaniak Public Cloud, Geneva,
# dc4-a). Exit-ready, not applied: ticket INK-WZY-83648-794, the
# Level 2 quota confirmation and written credit confirmation gate
# every apply, and the required variables make an apply on
# assumption impossible. Nothing here changes live DNS, Vercel,
# Neon or Infomaniak; live consumption stays at zero euros until
# the credit confirmation exists in writing.
#
# Topology (11 nodes): edge pair active-active, 3 data nodes
# (PostgreSQL 18 + Patroni + etcd voter each, strict remote_apply,
# watchdog fencing, RPO 0 for acknowledged commits), 3 vault nodes
# (OpenBao Raft, mlock, app-net only), admin pair, 1 mail node
# (Stalwart, backup through the object-storage egress diode).
# The staging witness is retired in this shape: each data node
# votes, and losing one data node keeps quorum and a synchronous
# standby, so writes survive a single node loss.
locals {
  pg_ha_policy = {
    synchronous_mode        = true
    synchronous_mode_strict = var.pg_synchronous_mode_strict
    synchronous_commit      = var.pg_synchronous_commit
    synchronous_node_count  = 1
    failsafe_mode           = false
    fencing_mode            = var.pg_fencing_mode
    etcd_voter_count        = var.pg_etcd_voter_count
    etcd_quorum             = 2
  }
  node_hosts = join("\n", [
    "10.10.2.11 rout-edge-1 rout-edge-1.app.internal",
    "10.10.2.12 rout-edge-2 rout-edge-2.app.internal",
    "10.10.2.21 rout-data-1 rout-data-1.app.internal",
    "10.10.2.22 rout-data-2 rout-data-2.app.internal",
    "10.10.2.23 rout-data-3 rout-data-3.app.internal",
    "10.10.2.41 rout-admin-1 rout-admin-1.app.internal",
    "10.10.2.42 rout-admin-2 rout-admin-2.app.internal",
    "10.10.2.51 rout-vault-1 rout-vault-1.app.internal",
    "10.10.2.52 rout-vault-2 rout-vault-2.app.internal",
    "10.10.2.53 rout-vault-3 rout-vault-3.app.internal",
    "10.10.2.61 rout-mail-1 rout-mail-1.app.internal",
    "10.10.3.21 rout-data-1.data.internal",
    "10.10.3.22 rout-data-2.data.internal",
    "10.10.3.23 rout-data-3.data.internal",
  ])
  nodes = {
    "edge-1"  = { role = "edge", app_ip = "10.10.2.11", data_ip = "", wg_address = "10.77.0.11/24" }
    "edge-2"  = { role = "edge", app_ip = "10.10.2.12", data_ip = "", wg_address = "10.77.0.12/24" }
    "data-1"  = { role = "data", app_ip = "10.10.2.21", data_ip = "10.10.3.21", wg_address = "" }
    "data-2"  = { role = "data", app_ip = "10.10.2.22", data_ip = "10.10.3.22", wg_address = "" }
    "data-3"  = { role = "data", app_ip = "10.10.2.23", data_ip = "10.10.3.23", wg_address = "" }
    "admin-1" = { role = "admin", app_ip = "10.10.2.41", data_ip = "", wg_address = "" }
    "admin-2" = { role = "admin", app_ip = "10.10.2.42", data_ip = "", wg_address = "" }
    "vault-1" = { role = "vault", app_ip = "10.10.2.51", data_ip = "", wg_address = "" }
    "vault-2" = { role = "vault", app_ip = "10.10.2.52", data_ip = "", wg_address = "" }
    "vault-3" = { role = "vault", app_ip = "10.10.2.53", data_ip = "", wg_address = "" }
    "mail-1"  = { role = "mail", app_ip = "10.10.2.61", data_ip = "", wg_address = "" }
  }
  user_data = {
    for name, node in local.nodes : name => templatefile(
      "${path.module}/../../../host/cloud-init.yaml.tftpl",
      {
        role                    = node.role
        node_name               = "rout-${name}"
        node_app_ip             = node.app_ip
        node_data_ip            = node.data_ip
        node_hosts              = local.node_hosts
        wireguard_admin_cidr    = var.wireguard_admin_cidr
        wireguard_address       = node.wg_address
        wireguard_peer_pubkey   = node.role == "edge" ? var.wireguard_admin_public_key : ""
        environment             = var.environment
        pg_sync_strict          = tostring(local.pg_ha_policy.synchronous_mode_strict)
        pg_sync_commit          = local.pg_ha_policy.synchronous_commit
        pg_fencing_mode         = local.pg_ha_policy.fencing_mode
        pg_etcd_voters          = tostring(local.pg_ha_policy.etcd_voter_count)
        edge_failover_mode      = var.edge_failover_mode
        private_mtu             = tostring(var.private_mtu)
        hw_attestation_mode     = var.hw_attestation_mode
        cinder_wal_type         = var.cinder_wal_type
        ipv6_mode               = var.ipv6_mode
        mail_port25_enabled     = tostring(var.mail_port25_enabled)
        egress_diode_cidr_count = tostring(length(var.object_storage_cidrs))
      }
    )
  }
  # Quota budget against the verified Level 1 quotas (10 instances,
  # 20 ports, 2026-12-12) and the requested Level 2 (100 ports, 50
  # subnets, broader compute). The budget is output so a plan
  # reviewer sees the shortfall instead of discovering it mid-apply.
  quota_budget = {
    instances_required = 11
    ports_required     = 17
    level1_instances   = 10
    level1_ports       = 20
    level2_requested   = "100 ports, 50 subnets, broader compute (requested 2026-12-15, unconfirmed)"
    apply_blocked      = "Level 2 quota + written credit confirmation + ticket INK-WZY-83648-794 answers"
  }
}

module "network" {
  source = "../../modules/network"

  external_network_name    = var.external_network_name
  edge_ipv6_cidr           = var.edge_ipv6_cidr
  ipv6_ra_mode             = var.ipv6_ra_mode
  ipv6_address_mode        = var.ipv6_address_mode
  wal_egress_mode          = "allowlist-proxy"
  s3_private_endpoint_cidr = ""
  private_mtu              = var.private_mtu
  ipv6_mode                = var.ipv6_mode
  object_storage_cidrs     = var.object_storage_cidrs
  vault_enabled            = true
  mail_enabled             = true
  mail_port25_enabled      = var.mail_port25_enabled
}

module "compute" {
  source = "../../modules/compute"

  edge_network_id         = module.network.edge_network_id
  app_network_id          = module.network.app_network_id
  data_network_id         = module.network.data_network_id
  security_group_names    = module.network.security_group_names
  key_pair_name           = var.key_pair_name
  data_node_count         = 3
  vault_node_count        = 3
  mail_node_count         = 1
  witness_enabled         = false
  cinder_wal_type         = var.cinder_wal_type
  mail_floating_ipv4_pool = var.floating_ipv4_pool
  mail_floating_ipv6_pool = var.floating_ipv6_pool
  user_data               = local.user_data
  metadata = merge(var.tags, {
    environment   = var.environment
    account_label = var.account_label
    pg_sync       = "strict-remote-apply"
    pg_fencing    = local.pg_ha_policy.fencing_mode
    etcd_voters   = tostring(local.pg_ha_policy.etcd_voter_count)
    hw_attest     = var.hw_attestation_mode
    ipv6_mode     = var.ipv6_mode
    private_mtu   = tostring(var.private_mtu)
  })
}

module "edge" {
  source = "../../modules/edge"

  mode               = var.dual_stack_mode
  failover_mode      = var.edge_failover_mode
  q7_evidence_ref    = var.q7_evidence_ref
  edge_network_id    = module.network.edge_network_id
  edge_subnet_v4_id  = module.network.edge_subnet_v4_id
  edge_subnet_v6_id  = module.network.edge_subnet_v6_id
  edge_instance_ids  = module.compute.edge_instance_ids
  edge_member_ips_v4 = module.compute.edge_edge_ips
  floating_ipv4_pool = var.floating_ipv4_pool
  floating_ipv6_pool = var.floating_ipv6_pool
}

# Three Object-Lock buckets, one per backup stream, so a compromised
# stream credential cannot read or lock another stream's backups.
module "storage_pg" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-pgbackrest-exit-f"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
module "storage_vault" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-openbao-snapshots-exit-f"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
module "storage_mail" {
  source = "../../modules/storage"

  backup_bucket_name = "rout-stalwart-backup-exit-f"
  object_lock_days   = var.object_lock_days
  tags               = var.tags
}
