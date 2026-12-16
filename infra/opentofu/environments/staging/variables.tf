variable "environment" {
  type        = string
  description = "Environment label."
  default     = "staging"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}
variable "account_label" {
  type        = string
  description = "Which Infomaniak account an apply targets; one stack is never split across accounts."
  default     = "rout-trial-staging"
}
variable "region" {
  type        = string
  description = "Infomaniak Public Cloud region (dc4-a verified 2026-12-12)."
  default     = "dc4-a"
}
variable "auth_url" {
  type        = string
  description = "Keystone identity URL (pub1; pub2 identity returns 503)."
  default     = "https://api.pub1.infomaniak.cloud/identity/v3"
}
variable "project_name" {
  type        = string
  description = "OpenStack project name (rout-staging; manager label PCP-7C2W7G3)."
  default     = "rout-staging"
}
variable "application_credential_id" {
  type        = string
  description = "Application credential id (not secret; secret via environment only)."
  default     = "72297ae9c373446a9121505562e4a84f"
}
variable "dual_stack_mode" {
  type        = string
  description = "octavia or own-edge. Required, no default: IPv4-only is not selectable."
  validation {
    condition     = contains(["octavia", "own-edge"], var.dual_stack_mode)
    error_message = "dual_stack_mode must be octavia or own-edge."
  }
}
variable "q7_evidence_ref" {
  type        = string
  description = "INK-WZY-83648-794 Q7 answer reference proving dual-stack support and RPKI ROA parity."
  validation {
    condition     = length(trimspace(var.q7_evidence_ref)) >= 8
    error_message = "q7_evidence_ref is required before any apply."
  }
}
variable "edge_ipv6_cidr" {
  type        = string
  description = "Tenant IPv6 prefix from the Q7 answer."
}
variable "ipv6_ra_mode" {
  type        = string
  description = "IPv6 RA mode from the Q7 answer."
}
variable "ipv6_address_mode" {
  type        = string
  description = "IPv6 address mode from the Q7 answer."
}
variable "floating_ipv6_pool" {
  type        = string
  description = "IPv6 floating IP pool from the Q7 answer."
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
variable "wal_egress_mode" {
  type        = string
  description = "allowlist-proxy or private-endpoint (Q6 proof)."
  default     = "allowlist-proxy"
}
variable "s3_private_endpoint_cidr" {
  type        = string
  description = "Private S3 endpoint CIDR, private-endpoint mode only."
  default     = ""
}
variable "s3_endpoint" {
  type        = string
  description = "Infomaniak Ceph S3 endpoint."
  default     = "https://s3.gva2.infomaniak.cloud"
}
variable "s3_region" {
  type        = string
  description = "S3-compatible signing region; verify at bootstrap."
  default     = "us-east-1"
}
variable "backup_bucket_name" {
  type        = string
  description = "pgBackRest bucket name."
  default     = "rout-pgbackrest-staging"
}
variable "object_lock_days" {
  type        = number
  description = "Object Lock COMPLIANCE retention days."
  default     = 30
}
variable "tags" {
  type        = map(string)
  description = "Common tags/metadata."
  default     = { project = "rout", phase = "5", managed-by = "opentofu", ha = "2-node" }
}

# Gate G9 resolved strict (Jona, 2026-12-14): these variables exist
# so the policy is explicit in every plan, and their validations
# accept exactly one value each. Non-strict synchronous replication
# is not selectable through OpenTofu; relaxing it requires a code
# change with explicit data-loss risk acceptance, reviewed like a
# migration. The runtime enforcement itself lives in
# infra/postgres-ha/patroni/patroni.yml.example (strict mode,
# remote_apply, watchdog-required fencing, failsafe off) and is
# cross-checked by infra/scripts/policy-check.py.
variable "pg_synchronous_mode_strict" {
  type        = bool
  description = "Strict synchronous replication: commits block without the synchronous standby, never degrade to async. Only true is accepted."
  default     = true
  validation {
    condition     = var.pg_synchronous_mode_strict == true
    error_message = "pg_synchronous_mode_strict must be true (gate G9 strict); async degradation is not selectable."
  }
}
variable "pg_synchronous_commit" {
  type        = string
  description = "PostgreSQL synchronous_commit level. Only remote_apply is accepted: commit ack implies apply on the synchronous standby."
  default     = "remote_apply"
  validation {
    condition     = var.pg_synchronous_commit == "remote_apply"
    error_message = "pg_synchronous_commit must be remote_apply (gate G9 strict)."
  }
}
variable "pg_fencing_mode" {
  type        = string
  description = "Automatic fencing for a partitioned ex-primary. Only watchdog-required is accepted: Patroni refuses to start without /dev/watchdog."
  default     = "watchdog-required"
  validation {
    condition     = var.pg_fencing_mode == "watchdog-required"
    error_message = "pg_fencing_mode must be watchdog-required (gate G9 strict)."
  }
}
variable "pg_etcd_voter_count" {
  type        = number
  description = "etcd voters for Patroni leader election: both data nodes plus the witness. Only 3 is accepted; 2 cannot form a safe quorum."
  default     = 3
  validation {
    condition     = var.pg_etcd_voter_count == 3
    error_message = "pg_etcd_voter_count must be 3 (data-1, data-2, witness) for quorum."
  }
}

# --- Exit F parameters (dc4-a decision matrix: infra/exit-f/README.md).
# Staging defaults preserve the current shape and keep every
# unproven capability closed; the exit-f environment requires each
# value explicitly. Nothing here guesses an Infomaniak fact. ---
variable "edge_failover_mode" {
  type        = string
  description = "dns-active-active, vrrp-allowed-address-pairs, fip-api-move or octavia-paired. Empty derives from dual_stack_mode (octavia -> octavia-paired, own-edge -> dns-active-active) for staging; exit-f requires the explicit ticket answer."
  default     = ""
  validation {
    condition     = contains(["", "dns-active-active", "vrrp-allowed-address-pairs", "fip-api-move", "octavia-paired"], var.edge_failover_mode)
    error_message = "edge_failover_mode must be empty (derive) or a named failover shape."
  }
}
variable "private_mtu" {
  type        = number
  description = "Private app/data network MTU, measured on staging after the ticket answer. 1500 is the staging placeholder, not a dc4-a claim."
  default     = 1500
  validation {
    condition     = var.private_mtu >= 1280 && var.private_mtu <= 9000
    error_message = "private_mtu must be between 1280 and 9000; measure it, do not guess it."
  }
}
variable "hw_attestation_mode" {
  type        = string
  description = "none-staging-only, vtpm2-quote or sev-snp. Which dc4-a offers (vTPM 2.0, AMD SEV-SNP, Secure Boot, dm-verity Glance image) is a ticket question; production refuses none-staging-only."
  default     = "none-staging-only"
  validation {
    condition     = contains(["none-staging-only", "vtpm2-quote", "sev-snp"], var.hw_attestation_mode)
    error_message = "hw_attestation_mode must be none-staging-only, vtpm2-quote or sev-snp."
  }
  validation {
    condition     = var.environment != "production" || var.hw_attestation_mode != "none-staging-only"
    error_message = "production requires a hardware attestation mode; none-staging-only is staging-only by name and by rule."
  }
}
variable "object_storage_cidrs" {
  type        = list(string)
  description = "Stable object-storage CIDRs for the egress diode, from the ticket answer. Empty keeps the diode closed."
  default     = []
  validation {
    condition = alltrue([for cidr in var.object_storage_cidrs :
      can(cidrhost(cidr, 1)) &&
      tonumber(split("/", cidr)[1]) > 0 &&
      (strcontains(cidr, ":") ? tonumber(split("/", cidr)[1]) >= 32 : tonumber(split("/", cidr)[1]) >= 16)
    ])
    error_message = "object_storage_cidrs must be valid CIDRs, never a default route, no wider than /16 (v4) or /32 (v6)."
  }
}
variable "cinder_wal_type" {
  type        = string
  description = "Cinder volume type for dedicated WAL volumes, from the ticket answer. CEPH_1_perf1 is the only type verified 2026-12-12."
  default     = "CEPH_1_perf1"
  validation {
    condition     = length(trimspace(var.cinder_wal_type)) > 0
    error_message = "cinder_wal_type must name a real volume type from the ticket answer."
  }
}
variable "ipv6_mode" {
  type        = string
  description = "dual-stack or dual-stack-udp443 (QUIC ingress both families, after UDP proof). No IPv4-only value exists."
  default     = "dual-stack"
  validation {
    condition     = contains(["dual-stack", "dual-stack-udp443"], var.ipv6_mode)
    error_message = "ipv6_mode must be dual-stack or dual-stack-udp443; IPv4-only is not selectable."
  }
}
variable "mail_port25_enabled" {
  type        = bool
  description = "Open SMTP port 25 on the mail node. Staging has no mail node, so true is rejected here; exit-f gates it on the dc4-a port-25/PTR proof."
  default     = false
  validation {
    condition     = var.mail_port25_enabled == false
    error_message = "staging has no mail node; mail_port25_enabled belongs to the exit-f environment after port-25 proof."
  }
}
