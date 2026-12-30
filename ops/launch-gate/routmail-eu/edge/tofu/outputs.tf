# ROUT / Delplanche
output "apply_enabled" {
  value       = var.apply_enabled
  description = "Must read false in every declarative/blueprint plan."
}

output "edge_node_count" {
  value = var.edge_node_count
}

output "node_names" {
  value = [for i in openstack_compute_instance_v2.edge : i.name]
}

output "floating_ipv4" {
  value       = [for f in openstack_networking_floatingip_v2.edge : f.address]
  description = "Empty while apply_enabled=false. DNS A records are set from this at the launch gate only."
}
