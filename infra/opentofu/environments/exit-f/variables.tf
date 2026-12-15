# Exit F target environment variables. Every dc4-a-dependent value
# is REQUIRED with no default: an apply without the ticket answers
# (INK-WZY-83648-794), the Level 2 quota confirmation and written
# credit confirmation is impossible rather than discouraged.
# Decision matrix: infra/exit-f/README.md. Nothing is guessed.
variable "environment" {
  type        = string
  description = "Environment label."
  default     = "production"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}
variable "account_label" {
  type        = string
  description = "Which Infomaniak account an apply targets; one stack is never split across accounts."
  default     = "rout-exit-f"
}
variable "region" {
  type        = string
  description = "Infomaniak Public Cloud region (dc4-a verified 2026-12-12)."
  default     = "dc4-a"
  validation {
    condition     = var.region == "dc4-a"
    error_message = "region must stay dc4-a, the verified Geneva region; another region is a new decision with new evidence."
  }
}
variable "auth_url" {
  type        = string
  description = "Keystone identity URL (pub1; pub2 identity returns 503)."
  default     = "https://api.pub1.infomaniak.cloud/identity/v3"
}
variable "project_name" {
  type        = string
  description = "OpenStack project name for the Exit F stack."
}
variable "application_credential_id" {
  type        = string
  description = "Application credential id (not secret; secret via environment only)."
}
variable "dual_stack_mode" {
  type        = string
  description = "octavia or own-edge. Own-edge is definitive; octavia remains selectable only with Q7 proof."
  validation {
    condition     = contains(["octavia", "own-edge"], var.dual_stack_mode)
    error_message = "dual_stack_mode must be octavia or own-edge."
  }
}
variable "q7_evidence_ref" {
  type        = string
  description = "INK-WZY-83648-794 answer reference proving dual-stack support and RPKI ROA parity."
  validation {
    condition     = length(trimspace(var.q7_evidence_ref)) >= 8
    error_message = "q7_evidence_ref is required before any apply."
  }
}
variable "edge_ipv6_cidr" {
  type        = string
  description = "Tenant IPv6 prefix from the ticket answer."
}
variable "ipv6_ra_mode" {
  type        = string
  description = "IPv6 RA mode from the ticket answer."
}
variable "ipv6_address_mode" {
  type        = string
  description = "IPv6 address mode from the ticket answer."
}
variable "floating_ipv6_pool" {
  type        = string
  description = "IPv6 floating IP pool from the ticket answer."
}
variable "floating_ipv4_pool" {
  type        = string
  description = "IPv4 floating IP pool (ext-floating1 verified)."
  default     = "ext-floating1"
}
variable "external_network_name" {
  type        = string
  description = "Shared external network (ext-net1 verified)."
  default     = "ext-net1"
}
variable "key_pair_name" {
  type        = string
  description = "Operator Ed25519 key pair name; break-glass/console only."
}
variable "wireguard_admin_public_key" {
  type        = string
  description = "Operator hardware-bound WireGuard PUBLIC key. Empty fails bootstrap closed."
  validation {
    condition     = length(trimspace(var.wireguard_admin_public_key)) == 44
    error_message = "wireguard_admin_public_key must be a 44-character WireGuard public key."
  }
}
variable "wireguard_admin_cidr" {
  type        = string
  description = "WireGuard management subnet; the admin peer is .2."
  default     = "10.77.0.0/24"
}
variable "s3_endpoint" {
  type        = string
  description = "Infomaniak Ceph S3 endpoint (publicly reachable only from dc4-a; no private link)."
  default     = "https://s3.gva2.infomaniak.cloud"
}
variable "s3_region" {
  type        = string
  description = "S3-compatible signing region; verify at bootstrap."
  default     = "us-east-1"
}
variable "object_lock_days" {
  type        = number
  description = "Object Lock COMPLIANCE retention days."
  default     = 30
}
variable "tags" {
  type        = map(string)
  description = "Common tags/metadata."
  default     = { project = "rout", phase = "exit-f", managed-by = "opentofu", ha = "3-node" }
}

# Sizing is an explicit decision too, required with no default:
# lean_ha keeps every HA invariant (same 11 nodes, same quorums,
# same strict sync) on smaller flavors/volumes; full_ha is the
# original Exit F sizing. Exact per-role breakdown and costs:
# infra/exit-f/README.md and the sizing_breakdown output. Neither
# profile weakens topology to save money: no 1-node, 2-vault or
# witness shortcuts exist in either.
variable "sizing_profile" {
  type        = string
  description = "lean_ha/full_ha: same 11-node HA topology. single_sovereign: 1 hardened node, all layers, namespace/Landlock/seccomp-isolated rout vs rout-admin; NO HA/quorum (explicit trade-off, see infra/exit-f/README.md). Scale-up to lean_ha/full_ha is this one variable."
  validation {
    condition     = contains(["lean_ha", "full_ha", "single_sovereign"], var.sizing_profile)
    error_message = "sizing_profile must be lean_ha, full_ha or single_sovereign; there is no default sizing."
  }
}

# --- The seven Exit F parameters, all required, no defaults. ---
variable "edge_failover_mode" {
  type        = string
  description = "dns-active-active, vrrp-allowed-address-pairs, fip-api-move or octavia-paired, per the dc4-a answer on allowed-address-pairs/VRRP versus FIP-API failover."
  validation {
    condition     = contains(["dns-active-active", "vrrp-allowed-address-pairs", "fip-api-move", "octavia-paired"], var.edge_failover_mode)
    error_message = "edge_failover_mode must name the proven failover shape."
  }
  validation {
    condition     = (var.edge_failover_mode == "octavia-paired") == (var.dual_stack_mode == "octavia")
    error_message = "octavia-paired requires dual_stack_mode=octavia; own-edge failover modes require dual_stack_mode=own-edge."
  }
}
variable "private_mtu" {
  type        = number
  description = "Private app/data MTU as answered by Infomaniak and measured on staging (DF ping). No default: 1500, 1450 and 9000 are all guesses until measured."
  validation {
    condition     = var.private_mtu >= 1280 && var.private_mtu <= 9000
    error_message = "private_mtu must be the measured value between 1280 and 9000."
  }
}
variable "hw_attestation_mode" {
  type        = string
  description = "vtpm2-quote or sev-snp for production, per the dc4-a answer on vTPM 2.0 / AMD SEV-SNP / Secure Boot. none-staging-only is rejected here."
  validation {
    condition     = contains(["vtpm2-quote", "sev-snp"], var.hw_attestation_mode)
    error_message = "hw_attestation_mode must be vtpm2-quote or sev-snp in the exit-f environment; unattested production is not selectable."
  }
}
variable "object_storage_cidrs" {
  type        = list(string)
  description = "Stable object-storage CIDRs for the egress diode, committed by Infomaniak in the ticket answer. Required and non-empty: backups without a diode do not start."
  validation {
    condition     = length(var.object_storage_cidrs) > 0
    error_message = "object_storage_cidrs must name the committed object-storage ranges; an empty diode blocks the apply."
  }
  validation {
    condition = alltrue([for cidr in var.object_storage_cidrs :
      can(cidrhost(cidr, 1)) &&
      tonumber(split("/", cidr)[1]) > 0 &&
      (strcontains(cidr, ":") ? tonumber(split("/", cidr)[1]) >= 32 : tonumber(split("/", cidr)[1]) >= 16)
    ])
    error_message = "object_storage_cidrs must be valid CIDRs, never a default route, no wider than /16 (v4) or /32 (v6)."
  }
  validation {
    condition     = anytrue([for cidr in var.object_storage_cidrs : !strcontains(cidr, ":")]) && anytrue([for cidr in var.object_storage_cidrs : strcontains(cidr, ":")])
    error_message = "object_storage_cidrs needs both families; dual-stack parity applies to the diode too."
  }
}
variable "cinder_wal_type" {
  type        = string
  description = "Best Cinder volume type for WAL fsync latency, per the ticket answer. CEPH_1_perf1 was the only type verified 2026-12-12; naming it here is an explicit decision, not a default."
  validation {
    condition     = length(trimspace(var.cinder_wal_type)) > 0
    error_message = "cinder_wal_type must name the ticket-confirmed WAL volume type."
  }
}
variable "ipv6_mode" {
  type        = string
  description = "dual-stack or dual-stack-udp443, per the dc4-a answer on direct IPv6 and anti-DDoS behaviour for UDP 443 on floating IPs."
  validation {
    condition     = contains(["dual-stack", "dual-stack-udp443"], var.ipv6_mode)
    error_message = "ipv6_mode must be dual-stack or dual-stack-udp443; IPv4-only is not selectable."
  }
}
variable "mail_port25_enabled" {
  type        = bool
  description = "Open SMTP port 25 in/out. Required explicit decision after Infomaniak proves outbound TCP/25 and custom PTR in dc4-a; false keeps MX closed and mail on submission only."
}

# Gate G9 strict, identical to staging: only the strict values exist.
variable "pg_synchronous_mode_strict" {
  type        = bool
  description = "Strict synchronous replication. Only true is accepted."
  default     = true
  validation {
    condition     = var.pg_synchronous_mode_strict == true
    error_message = "pg_synchronous_mode_strict must be true (gate G9 strict)."
  }
}
variable "pg_synchronous_commit" {
  type        = string
  description = "PostgreSQL synchronous_commit level. Only remote_apply is accepted."
  default     = "remote_apply"
  validation {
    condition     = var.pg_synchronous_commit == "remote_apply"
    error_message = "pg_synchronous_commit must be remote_apply (gate G9 strict)."
  }
}
variable "pg_fencing_mode" {
  type        = string
  description = "Automatic fencing. Only watchdog-required is accepted."
  default     = "watchdog-required"
  validation {
    condition     = var.pg_fencing_mode == "watchdog-required"
    error_message = "pg_fencing_mode must be watchdog-required (gate G9 strict)."
  }
}
variable "pg_etcd_voter_count" {
  type        = number
  description = "etcd voters: one per data node in the 3-node shape. Only 3 is accepted."
  default     = 3
  validation {
    condition     = var.pg_etcd_voter_count == 3
    error_message = "pg_etcd_voter_count must be 3 (data-1, data-2, data-3) for quorum."
  }
}
