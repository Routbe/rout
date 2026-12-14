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
