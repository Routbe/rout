output "dual_stack_mode" {
  description = "Selected edge shape (octavia or own-edge)."
  value       = module.edge.mode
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
  description = "Fixed internal IPs per node."
  value       = module.compute.node_inventory
}
output "backup_bucket" {
  description = "pgBackRest Object-Lock bucket."
  value       = module.storage.backup_bucket
}
output "staging_hostname" {
  description = "Staging hostname; DNS is added only after apply, live rout.be stays untouched."
  value       = "eu-staging.rout.be"
}

output "pg_ha_policy" {
  description = "Gate G9 strict PostgreSQL HA policy: strict synchronous replication, remote_apply, watchdog-required fencing, 3-voter etcd quorum. Non-strict values fail variable validation."
  value       = local.pg_ha_policy
}
