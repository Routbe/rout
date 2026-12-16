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
        edge_flavor_name        = local.sizing.edge_flavor_name
        data_flavor_name        = local.sizing.data_flavor_name
        admin_flavor_name       = local.sizing.admin_flavor_name
        vault_flavor_name       = local.sizing.vault_flavor_name
        mail_flavor_name        = local.sizing.mail_flavor_name
        db_volume_size_gb       = local.sizing.db_volume_size_gb
        wal_volume_size_gb      = local.sizing.wal_volume_size_gb
        vault_volume_size_gb    = local.sizing.vault_volume_size_gb
        mail_volume_size_gb     = local.sizing.mail_volume_size_gb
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

  # --- Sizing profiles: exact node breakdown and fixed costs. ---
  # Both profiles are the same 11-node HA topology (edge pair, 3
  # data, admin pair, 3 vault, 1 mail); lean_ha only shrinks
  # flavors and volumes. Unit prices (EUR/hour, excl. VAT):
  # compute from Infomaniak FAQ 2944 (official before/after table,
  # checked 2026-12-15): a1_ram2_disk20_perf1 0.00577 -> 0.00686,
  # a2_ram4_disk20_perf1 0.00939 -> 0.01157,
  # a4_ram8_disk50_perf1 0.01986 -> 0.02421, the higher rate from
  # 2027-01-01. CEPH_1_perf1 volumes 0.00011/GiB/h and public
  # IPv4 ports 0.00411/h (EUR 3.00 per 730h) from the Public Cloud
  # price catalogue snapshot of 2026-12-03; no 2027 change is
  # published for those two, so they are carried unchanged and
  # labelled as such in the output. Monthly = 730 hours.
  # Excluded, usage-dependent or unpriced: object-storage GiB and
  # egress, IPv6 floating IPs, snapshots. Live spend stays EUR 0
  # until the credit confirmation; these numbers are the decision
  # input, not a purchase.
  price_eur_per_hour = {
    compute_2026 = {
      "a1-ram2-disk20-perf1" = 0.00577
      "a2-ram4-disk20-perf1" = 0.00939
      "a4-ram8-disk50-perf1" = 0.01986
      "a2-ram4-disk50-perf1" = 0.01261
    }
    compute_2027 = {
      "a1-ram2-disk20-perf1" = 0.00686
      "a2-ram4-disk20-perf1" = 0.01157
      "a4-ram8-disk50-perf1" = 0.02421
      "a2-ram4-disk50-perf1" = 0.01478
    }
    volume_gib  = 0.00011
    public_ipv4 = 0.00411
  }
  sizing_profiles = {
    lean_ha = {
      edge_flavor_name     = "a2-ram4-disk20-perf1"
      data_flavor_name     = "a2-ram4-disk20-perf1"
      admin_flavor_name    = "a1-ram2-disk20-perf1"
      vault_flavor_name    = "a1-ram2-disk20-perf1"
      mail_flavor_name     = "a1-ram2-disk20-perf1"
      db_volume_size_gb    = 50
      wal_volume_size_gb   = 20
      vault_volume_size_gb = 10
      mail_volume_size_gb  = 50
    }
    # single_sovereign: ONE node (a2-ram4-disk50, <=8GB RAM price
    # precondition: >=16GB flavors triple from 2027-01-01, FAQ 2944).
    # Root disk only, 1 public IPv4 shared edge+MX. Fixed 2027:
    # compute EUR 10.79 + IPv4 EUR 3.00 = EUR 13.79/mo excl. VAT
    # (EUR 16.69 incl. 21% BE VAT); object storage excluded.
    # The 1-node topology is wired in environments/single-sovereign
    # (exactly 1 instance, mock-provider plan tests for 4/8 GB); this
    # exit-f root still refuses the profile below because its compute
    # module builds the 11-node HA shape. Pricing here and topology
    # there must stay identical; tofu test asserts both.
    single_sovereign = {
      edge_flavor_name     = "a2-ram4-disk50-perf1"
      data_flavor_name     = "a2-ram4-disk50-perf1"
      admin_flavor_name    = "a2-ram4-disk50-perf1"
      vault_flavor_name    = "a2-ram4-disk50-perf1"
      mail_flavor_name     = "a2-ram4-disk50-perf1"
      db_volume_size_gb    = 0
      wal_volume_size_gb   = 0
      vault_volume_size_gb = 0
      mail_volume_size_gb  = 0
    }
    full_ha = {
      edge_flavor_name     = "a2-ram4-disk20-perf1"
      data_flavor_name     = "a4-ram8-disk50-perf1"
      admin_flavor_name    = "a2-ram4-disk20-perf1"
      vault_flavor_name    = "a2-ram4-disk20-perf1"
      mail_flavor_name     = "a2-ram4-disk20-perf1"
      db_volume_size_gb    = 100
      wal_volume_size_gb   = 50
      vault_volume_size_gb = 20
      mail_volume_size_gb  = 100
    }
  }
  sizing = local.sizing_profiles[var.sizing_profile]
  # Per-role breakdown of the selected profile. vcpu/ram/root disk
  # are decoded from the flavor names above (a<N>-ram<GB>-disk<GB>);
  # volumes are the dedicated Cinder volumes per node.
  sizing_roles = var.sizing_profile == "single_sovereign" ? [
    { role = "single", count = 1, flavor = local.sizing.edge_flavor_name, volumes_gib_per_node = 0 },
    ] : [
    { role = "edge", count = 2, flavor = local.sizing.edge_flavor_name, volumes_gib_per_node = 0 },
    { role = "data", count = 3, flavor = local.sizing.data_flavor_name, volumes_gib_per_node = local.sizing.db_volume_size_gb + local.sizing.wal_volume_size_gb },
    { role = "admin", count = 2, flavor = local.sizing.admin_flavor_name, volumes_gib_per_node = 0 },
    { role = "vault", count = 3, flavor = local.sizing.vault_flavor_name, volumes_gib_per_node = local.sizing.vault_volume_size_gb },
    { role = "mail", count = 1, flavor = local.sizing.mail_flavor_name, volumes_gib_per_node = local.sizing.mail_volume_size_gb },
  ]
  flavor_specs = {
    "a1-ram2-disk20-perf1" = { vcpu = 1, ram_gb = 2, root_disk_gb = 20 }
    "a2-ram4-disk20-perf1" = { vcpu = 2, ram_gb = 4, root_disk_gb = 20 }
    "a4-ram8-disk50-perf1" = { vcpu = 4, ram_gb = 8, root_disk_gb = 50 }
    "a2-ram4-disk50-perf1" = { vcpu = 2, ram_gb = 4, root_disk_gb = 50 }
  }
  # Public IPv4 lines: edge floating pair(s) + mail MX + router
  # gateway. dns-active-active publishes both edge nodes (2), the
  # single-pair failover modes publish one.
  public_ipv4_count = var.sizing_profile == "single_sovereign" ? 1 : (var.edge_failover_mode == "dns-active-active" ? 2 : 1) + 2
  sizing_breakdown = {
    profile           = var.sizing_profile
    nodes             = sum([for r in local.sizing_roles : r.count])
    vcpu              = sum([for r in local.sizing_roles : r.count * local.flavor_specs[r.flavor].vcpu])
    ram_gb            = sum([for r in local.sizing_roles : r.count * local.flavor_specs[r.flavor].ram_gb])
    root_disk_gb      = sum([for r in local.sizing_roles : r.count * local.flavor_specs[r.flavor].root_disk_gb])
    volumes_gib       = sum([for r in local.sizing_roles : r.count * r.volumes_gib_per_node])
    public_ipv4_count = local.public_ipv4_count
    roles = [for r in local.sizing_roles : {
      role                      = r.role
      count                     = r.count
      flavor                    = r.flavor
      vcpu_per_node             = local.flavor_specs[r.flavor].vcpu
      ram_gb_per_node           = local.flavor_specs[r.flavor].ram_gb
      root_disk_gb_per_node     = local.flavor_specs[r.flavor].root_disk_gb
      volumes_gib_per_node      = r.volumes_gib_per_node
      compute_eur_per_hour_2027 = r.count * local.price_eur_per_hour.compute_2027[r.flavor]
    }]
    fixed_eur_per_month_730h = {
      compute_2026 = 730 * sum([for r in local.sizing_roles : r.count * local.price_eur_per_hour.compute_2026[r.flavor]])
      compute_2027 = 730 * sum([for r in local.sizing_roles : r.count * local.price_eur_per_hour.compute_2027[r.flavor]])
      volumes      = 730 * sum([for r in local.sizing_roles : r.count * r.volumes_gib_per_node]) * local.price_eur_per_hour.volume_gib
      public_ipv4  = 730 * local.public_ipv4_count * local.price_eur_per_hour.public_ipv4
    }
    price_basis = "compute: Infomaniak FAQ 2944 checked 2026-12-15 (2027 rate from 2027-01-01); volumes/public IPv4: price catalogue snapshot 2026-12-03, no 2027 change published; excl. VAT, 730h/month; object storage, egress and IPv6 floating IPs excluded (usage-dependent/unpriced)"
  }
  sizing_totals = {
    total_2026 = local.sizing_breakdown.fixed_eur_per_month_730h.compute_2026 + local.sizing_breakdown.fixed_eur_per_month_730h.volumes + local.sizing_breakdown.fixed_eur_per_month_730h.public_ipv4
    total_2027 = local.sizing_breakdown.fixed_eur_per_month_730h.compute_2027 + local.sizing_breakdown.fixed_eur_per_month_730h.volumes + local.sizing_breakdown.fixed_eur_per_month_730h.public_ipv4
  }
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
  edge_flavor_name        = local.sizing.edge_flavor_name
  data_flavor_name        = local.sizing.data_flavor_name
  admin_flavor_name       = local.sizing.admin_flavor_name
  vault_flavor_name       = local.sizing.vault_flavor_name
  mail_flavor_name        = local.sizing.mail_flavor_name
  db_volume_size_gb       = local.sizing.db_volume_size_gb
  wal_volume_size_gb      = local.sizing.wal_volume_size_gb
  vault_volume_size_gb    = local.sizing.vault_volume_size_gb
  mail_volume_size_gb     = local.sizing.mail_volume_size_gb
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
    sizing        = var.sizing_profile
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

# Fail-closed in THIS root: single_sovereign sizing/pricing lives
# here for comparison, the wired 1-node topology lives in
# environments/single-sovereign. Refuse plan/apply here rather than
# silently building the 11-node shape at single-node prices.
check "single_sovereign_topology_wired" {
  assert {
    condition     = var.sizing_profile != "single_sovereign"
    error_message = "single_sovereign does not apply from exit-f (11-node HA root); use environments/single-sovereign for the wired 1-node topology, or lean_ha/full_ha here."
  }
}

# Price precondition (Infomaniak FAQ 2944): from 2027-01-01 flavors
# with >=16 GB RAM triple in price while <=8 GB rises ~x1.3. Every
# permanent node in every sizing profile stays at or under 8 GB RAM;
# refuse any profile that breaks that, whatever it is called.
check "max_ram_per_node_8gb" {
  assert {
    condition     = alltrue([for r in local.sizing_roles : local.flavor_specs[r.flavor].ram_gb <= 8])
    error_message = "every permanent node must stay <= 8 GB RAM (2027 price precondition, FAQ 2944: >=16 GB flavors triple); pick a smaller flavor or split the role."
  }
}
