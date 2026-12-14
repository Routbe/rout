variable "mode" {
  type        = string
  description = "octavia (paired v4+v6 load balancers) or own-edge (floating v4+v6 per edge node). No default: an IPv4-only apply must be impossible to select by omission."
  validation {
    condition     = contains(["octavia", "own-edge"], var.mode)
    error_message = "mode must be octavia or own-edge; there is no IPv4-only mode."
  }
}
variable "q7_evidence_ref" {
  type        = string
  description = "Reference to the INK-WZY-83648-794 Q7 answer proving dual-stack VIP/floating IPv6, IPv6 health checks and RPKI ROA parity. Required so this module cannot be applied on assumption."
  validation {
    condition     = length(trimspace(var.q7_evidence_ref)) >= 8
    error_message = "q7_evidence_ref is required: record the ticket answer that proves dual-stack support before any apply."
  }
}
variable "edge_network_id" {
  type        = string
  description = "Edge network id (own-edge port lookup)."
}
variable "edge_subnet_v4_id" {
  type        = string
  description = "Edge IPv4 subnet id."
}
variable "edge_subnet_v6_id" {
  type        = string
  description = "Edge IPv6 subnet id."
}
variable "edge_instance_ids" {
  type        = list(string)
  description = "Both edge instance ids."
  validation {
    condition     = length(var.edge_instance_ids) == 2
    error_message = "Exactly two edge instances are required for HA."
  }
}
variable "edge_member_ips_v4" {
  type        = list(string)
  description = "Edge fixed IPv4 addresses on edge-net (Octavia members)."
  validation {
    condition     = length(var.edge_member_ips_v4) == 2
    error_message = "Exactly two edge member addresses are required."
  }
}
variable "floating_ipv4_pool" {
  type        = string
  description = "IPv4 floating IP pool (ext-floating1, verified 2026-12-12)."
  default     = "ext-floating1"
}
variable "floating_ipv6_pool" {
  type        = string
  description = "IPv6 floating IP pool from the Q7 answer. Required in both modes."
  validation {
    condition     = length(trimspace(var.floating_ipv6_pool)) > 0
    error_message = "floating_ipv6_pool is required from the Q7 answer; AAAA parity needs a public IPv6 address."
  }
}
