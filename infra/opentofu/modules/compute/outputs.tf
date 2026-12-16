output "edge_instance_ids" {
  description = "Edge instance ids, index-aligned with the zones."
  value       = openstack_compute_instance_v2.edge[*].id
}
output "edge_edge_ips" {
  description = "Edge fixed IPv4 addresses on edge-net (LB members)."
  value       = local.edge_edge_ips
}
output "data_instance_ids" {
  description = "Data instance ids."
  value       = openstack_compute_instance_v2.data[*].id
}
output "admin_instance_ids" {
  description = "Admin instance ids."
  value       = openstack_compute_instance_v2.admin[*].id
}
output "witness_instance_id" {
  description = "Witness instance id, empty when the 3-data-node shape retires it."
  value       = var.witness_enabled ? openstack_compute_instance_v2.witness[0].id : ""
}
output "vault_instance_ids" {
  description = "OpenBao Raft node instance ids."
  value       = openstack_compute_instance_v2.vault[*].id
}
output "mail_instance_ids" {
  description = "Stalwart mail node instance ids."
  value       = openstack_compute_instance_v2.mail[*].id
}
output "node_inventory" {
  description = "Fixed app-net IPs; mirror of /etc/hosts and nftables pins."
  value = merge(
    {
      "rout-edge-1"  = local.edge_app_ips[0]
      "rout-edge-2"  = local.edge_app_ips[1]
      "rout-admin-1" = local.admin_app_ips[0]
      "rout-admin-2" = local.admin_app_ips[1]
    },
    { for i in range(var.data_node_count) : "rout-data-${i + 1}" => local.data_app_ips[i] },
    var.witness_enabled ? { "rout-witness-1" = local.witness_app_ip } : {},
    { for i in range(var.vault_node_count) : "rout-vault-${i + 1}" => local.vault_app_ips[i] },
    var.mail_node_count > 0 ? { "rout-mail-1" = local.mail_app_ip } : {},
  )
}
output "mail_public_ipv4_addresses" {
  description = "Mail MX A-record address, empty without floating pools."
  value       = openstack_networking_floatingip_v2.mail_v4[*].address
}
output "mail_public_ipv6_addresses" {
  description = "Mail MX AAAA-record address, parity with IPv4."
  value       = openstack_networking_floatingip_v2.mail_v6[*].address
}
