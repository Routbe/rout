output "node_inventory" {
  description = "The one DB node in this environment."
  value       = [
    {
      name              = openstack_compute_instance_v2.db.name
      flavor            = local.sizing.flavor_name
      vcpu              = local.sizing.vcpu
      ram_gb            = local.sizing.ram_gb
      root_disk_gb      = local.sizing.root_disk_gb
      availability_zone = var.availability_zone
      private_ip        = local.db_private_ip
      public_ip         = null
    }
  ]
}

output "db_private_ip" {
  description = "Fixed private address of the DB node on rout-db-net. There is no public address output because none exists."
  value       = local.db_private_ip
}

output "app_private_ip" {
  description = "Fixed private address v9 uses on rout-db-net after its own second-NIC generation; the only source allowed to reach 6432/5432."
  value       = local.app_private_ip
}

output "pgbouncer_endpoint" {
  description = "Private PgBouncer endpoint for application traffic (mTLS verify-full, cert CN is the login role)."
  value       = "${local.db_private_ip}:6432"
}

output "postgres_endpoint" {
  description = "Private PostgreSQL endpoint for omni/migrator/backup only (mTLS verify-full); application traffic uses PgBouncer."
  value       = "${local.db_private_ip}:5432"
}

output "data_volume" {
  description = "LUKS2 data volume shape, including the perf1 start and the perf2 gate state."
  value       = {
    name              = openstack_blockstorage_volume_v3.data.name
    size_gib          = var.data_volume_size_gb
    volume_type       = var.data_volume_type
    availability_zone = var.availability_zone
    perf2_ticket      = "INK-WZY-83648-794"
    perf2_gate_open   = local.topology.perf2_gate_open
  }
}

output "topology" {
  description = "Private-only topology invariants: 1 node, 1 private network, 0 floating/public IPs, 0 public 5432/6432, no SSH ingress."
  value       = local.topology
}

output "quota_budget" {
  description = "Quota this environment consumes, so the plan shows its cost in project limits before any apply."
  value       = local.quota_budget
}

output "sizing_breakdown" {
  description = "Node sizing actually planned; cost arithmetic lives in the blueprint and is re-priced without credits before fase 3."
  value       = {
    flavor       = local.sizing.flavor_name
    vcpu         = local.sizing.vcpu
    ram_gb       = local.sizing.ram_gb
    root_disk_gb = local.sizing.root_disk_gb
    volumes_gib  = var.data_volume_size_gb
    volume_type  = var.data_volume_type
    nodes        = 1
    floating_ips = 0
    public_ips   = 0
  }
}
