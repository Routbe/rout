output "node_inventory" {
  description = "Fixed internal IP of the one node (1 node by design, no HA)."
  value       = { "rout-single-1" = "10.10.1.11" }
}
output "public_ipv4_addresses" {
  description = "A-record address after apply and parity verification; shared by edge and MX."
  value       = [openstack_networking_floatingip_v2.single_v4.address]
}
output "public_ipv6_addresses" {
  description = "AAAA-record address after apply and parity verification; publish with the A record, never alone."
  value       = [openstack_networking_floatingip_v2.single_v6.address]
}
output "mail_public_addresses" {
  description = "Mail MX addresses: the same floating pair as the edge in this shape; PTR proof gates port 25."
  value = {
    ipv4 = [openstack_networking_floatingip_v2.single_v4.address]
    ipv6 = [openstack_networking_floatingip_v2.single_v6.address]
  }
}
output "backup_buckets" {
  description = "Object-Lock buckets per backup stream."
  value = {
    pg    = module.storage_pg.backup_bucket
    vault = module.storage_vault.backup_bucket
    mail  = module.storage_mail.backup_bucket
  }
}
output "single_sovereign_parameters" {
  description = "The dc4-a parameters as applied to this plan, plus the gates that still block a real apply."
  value = {
    ram_gb                   = var.ram_gb
    flavor                   = local.sizing.flavor_name
    private_mtu              = var.private_mtu
    hw_attestation_mode      = var.hw_attestation_mode
    object_storage_cidrs     = var.object_storage_cidrs
    egress_diode_open        = length(var.object_storage_cidrs) > 0
    ipv6_mode                = var.ipv6_mode
    mail_port25_enabled      = var.mail_port25_enabled
    q7_evidence_ref          = var.q7_evidence_ref
    host_isolation_proof_ref = var.host_isolation_proof_ref
    ha                       = "none-single-node"
    apply_gates_still_open   = "dc4-a ticket answers, Level 2 confirmation, working credential route, exact flavor-name discovery, host isolation proof, explicit akkoord; mock-provider plans prove shape and cost only"
  }
}
output "quota_budget" {
  description = "Resource budget versus verified Level 1 quotas, the requested Level 2, and the EUR 300 credits."
  value       = local.quota_budget
}
output "sizing_breakdown" {
  description = "Exact 1-node breakdown and fixed monthly costs (730h) for the selected ram_gb; see price_basis for sources and exclusions."
  value       = local.sizing_breakdown
}
