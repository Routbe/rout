output "mode" {
  description = "Selected edge shape."
  value       = var.mode
}
output "public_ipv4_addresses" {
  description = "Public IPv4 addresses for the A records (LB or per-node pair)."
  value       = local.octavia ? [openstack_networking_floatingip_v2.lb_v4[0].address] : openstack_networking_floatingip_v2.node_v4[*].address
}
output "public_ipv6_addresses" {
  description = "Public IPv6 addresses for the AAAA records; always the same count as IPv4 in own-edge mode, one paired VIP in octavia mode."
  value       = local.octavia ? [openstack_networking_floatingip_v2.lb_v6[0].address] : openstack_networking_floatingip_v2.node_v6[*].address
}
output "q7_evidence_ref" {
  description = "Dual-stack proof reference recorded with the plan."
  value       = local.q7_evidence_ref
}
output "dns_pairing_rule" {
  description = "Binding DNS rule for whichever shape is applied."
  value       = "Publish A and AAAA together with equal TTL; a health failure removes a node's A+AAAA pair together, never one family only. No AAAA before the DNS/cutover verifier proves parity."
}
output "failover_mode" {
  description = "Selected edge failover shape (ticket-gated; see variables.tf)."
  value       = var.failover_mode
}
