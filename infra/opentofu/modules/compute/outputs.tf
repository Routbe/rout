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
  description = "Witness instance id."
  value       = openstack_compute_instance_v2.witness.id
}
output "node_inventory" {
  description = "Fixed app-net IPs; mirror of /etc/hosts and nftables pins."
  value = {
    "rout-edge-1"    = local.edge_app_ips[0]
    "rout-edge-2"    = local.edge_app_ips[1]
    "rout-data-1"    = local.data_app_ips[0]
    "rout-data-2"    = local.data_app_ips[1]
    "rout-witness-1" = local.witness_app_ip
    "rout-admin-1"   = local.admin_app_ips[0]
    "rout-admin-2"   = local.admin_app_ips[1]
  }
}
