output "dual_stack_mode" {
  description = "Selected edge shape (octavia or own-edge)."
  value       = module.edge.mode
}
output "edge_failover_mode" {
  description = "Selected failover shape (ticket-gated)."
  value       = module.edge.failover_mode
}
output "public_ipv4_addresses" {
  description = "A-record addresses after apply and parity verification."
  value       = module.edge.public_ipv4_addresses
}
output "public_ipv6_addresses" {
  description = "AAAA-record addresses after apply and parity verification."
  value       = module.edge.public_ipv6_addresses
}
output "dns_pairing_rule" {
  description = "Binding A+AAAA pairing rule."
  value       = module.edge.dns_pairing_rule
}
output "node_inventory" {
  description = "Fixed internal IPs per node (11 nodes)."
  value       = module.compute.node_inventory
}
output "backup_buckets" {
  description = "Object-Lock buckets per backup stream."
  value = {
    pg    = module.storage_pg.backup_bucket
    vault = module.storage_vault.backup_bucket
    mail  = module.storage_mail.backup_bucket
  }
}
output "pg_ha_policy" {
  description = "Gate G9 strict PostgreSQL HA policy across the 3 data nodes."
  value       = local.pg_ha_policy
}
output "exit_f_parameters" {
  description = "The seven Exit F parameters as applied to this plan."
  value = {
    edge_failover_mode   = var.edge_failover_mode
    private_mtu          = var.private_mtu
    hw_attestation_mode  = var.hw_attestation_mode
    object_storage_cidrs = var.object_storage_cidrs
    egress_diode_open    = module.network.egress_diode.open
    cinder_wal_type      = var.cinder_wal_type
    ipv6_mode            = var.ipv6_mode
    mail_port25_enabled  = var.mail_port25_enabled
  }
}
output "quota_budget" {
  description = "Instance/port budget versus verified Level 1 quotas and the requested Level 2."
  value       = local.quota_budget
}
output "mail_public_addresses" {
  description = "Mail MX A+AAAA pair; publish together, PTR proof gates port 25."
  value = {
    ipv4 = module.compute.mail_public_ipv4_addresses
    ipv6 = module.compute.mail_public_ipv6_addresses
  }
}

output "sizing_breakdown" {
  description = "Exact per-role node breakdown and fixed monthly costs (730h, excl. VAT) of the selected sizing_profile; see price_basis for sources and exclusions."
  value       = merge(local.sizing_breakdown, local.sizing_totals)
}
