output "node_inventory" {
  description = "The one node (1 node by design, no HA) and its Neutron-assigned ext-net1 addresses; unknown until apply, new after every recreation (no floating IP to retain)."
  value = {
    "rout-single-1" = {
      network      = var.external_network_name
      access_ipv4  = openstack_compute_instance_v2.single.access_ip_v4
      access_ipv6  = openstack_compute_instance_v2.single.access_ip_v6
      fixed_ip_v4  = one(openstack_compute_instance_v2.single.network).fixed_ip_v4
      fixed_ip_v6  = one(openstack_compute_instance_v2.single.network).fixed_ip_v6
      network_uuid = one(openstack_compute_instance_v2.single.network).uuid
    }
  }
}
output "public_ipv4_addresses" {
  description = "A-record address after apply and parity verification: the direct ext-net1 IPv4, shared by edge and MX."
  value       = [openstack_compute_instance_v2.single.access_ip_v4]
}
output "public_ipv6_addresses" {
  description = "AAAA-record address after apply and parity verification: the direct ext-net1 IPv6; publish with the A record, never alone."
  value       = [openstack_compute_instance_v2.single.access_ip_v6]
}
output "mail_public_addresses" {
  description = "Mail MX addresses: the same direct ext-net1 pair as the edge in this shape; PTR proof on these addresses gates port 25."
  value = {
    ipv4 = [openstack_compute_instance_v2.single.access_ip_v4]
    ipv6 = [openstack_compute_instance_v2.single.access_ip_v6]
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
    network_topology         = "direct-ext-net1"
    external_network_name    = var.external_network_name
    ext_net_mtu              = var.ext_net_mtu
    private_networks         = 0
    routers                  = 0
    floating_ips             = 0
    hw_attestation_mode      = var.hw_attestation_mode
    object_storage_cidrs     = var.object_storage_cidrs
    egress_diode_open        = length(var.object_storage_cidrs) > 0
    ipv6_mode                = var.ipv6_mode
    mail_port25_enabled      = var.mail_port25_enabled
    q7_evidence_ref          = var.q7_evidence_ref
    host_isolation_proof_ref = var.host_isolation_proof_ref
    ha                       = "none-single-node"
    apply_gates_still_open   = "explicit GO/akkoord, working credential route, exact real plan review, host isolation proof, dc4-a answers for attestation/PTR/port 25/UDP 443/diode CIDRs; Level 1 quota enough and flavor a4-ram8-disk50-perf1 / Debian 13 trixie / ext-net1 dual-stack verified in Horizon 2026-12-16; mock-provider plans prove shape and cost only, no apply without GO"
  }
}
output "quota_budget" {
  description = "Resource budget versus verified Level 1 quotas (enough for this shape, no Level 2 wait) and the EUR 300 credits."
  value       = local.quota_budget
}
output "sizing_breakdown" {
  description = "Exact 1-node breakdown and fixed monthly costs (730h) for the selected ram_gb; see price_basis for sources and exclusions."
  value       = local.sizing_breakdown
}
