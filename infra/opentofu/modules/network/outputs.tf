output "edge_network_id" {
  description = "Edge network id (dual-stack)."
  value       = openstack_networking_network_v2.edge.id
}
output "app_network_id" {
  description = "App network id (no router)."
  value       = openstack_networking_network_v2.app.id
}
output "data_network_id" {
  description = "Data network id (no router, replication only)."
  value       = openstack_networking_network_v2.data.id
}
output "edge_subnet_v4_id" {
  description = "Edge IPv4 subnet id."
  value       = openstack_networking_subnet_v2.edge_v4.id
}
output "edge_subnet_v6_id" {
  description = "Edge IPv6 subnet id."
  value       = openstack_networking_subnet_v2.edge_v6.id
}
output "security_group_names" {
  description = "One security group name per role."
  value = {
    edge    = openstack_networking_secgroup_v2.edge.name
    data    = openstack_networking_secgroup_v2.data.name
    witness = openstack_networking_secgroup_v2.witness.name
    admin   = openstack_networking_secgroup_v2.admin.name
  }
}
