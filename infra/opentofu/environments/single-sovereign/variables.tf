# single_sovereign environment variables. Every dc4-a-dependent value
# is REQUIRED with no default, exactly as in exit-f: an apply without
# the ticket INK-WZY-83648-794 answers, the Level 2 quota
# confirmation, a working credential route and explicit operator
# akkoord is impossible rather than discouraged. The EUR 300 credits
# (confirmed in writing 2026-12-15, until 2027-03-31) are not an
# apply akkoord; live consumption stays EUR 0 until those gates pass.
# Decision matrix: infra/exit-f/README.md. Nothing is guessed.
variable "environment" {
  type        = string
  description = "Environment label. staging is the 24-48h soak shape; production is the same one node after the soak gates pass."
  default     = "staging"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}
variable "account_label" {
  type        = string
  description = "Which Infomaniak account an apply targets; one stack is never split across accounts."
  default     = "rout-single-sovereign"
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
  description = "OpenStack project name for the single-sovereign stack."
}
variable "application_credential_id" {
  type        = string
  description = "Application credential id (not secret; secret via environment only). GAP 2026-12-16: the vault route cannot inject the secret into the Keystone JSON body (401 reproduced), so a working credential route is itself an apply gate."
}
variable "availability_zone" {
  type        = string
  description = "Single zone for the one node (az-1/az-2/az-3 selectable, verified 2026-12-12). One node has no zone redundancy by design; that is the explicit single_sovereign trade-off."
  default     = "az-1"
  validation {
    condition     = contains(["az-1", "az-2", "az-3"], var.availability_zone)
    error_message = "availability_zone must be az-1, az-2 or az-3."
  }
}
variable "image_id" {
  type        = string
  description = "Optional exact image id override. Empty uses image_name lookup."
  default     = ""
}
variable "image_name" {
  type        = string
  description = "Jona dc4-a choice 2026-12-16: Debian 13 trixie (Horizon discovery)."
  default     = "Debian 13 trixie"
}
variable "volume_type" {
  type        = string
  description = "Jona dc4-a choice: only Horizon volume type CEPH_1_perf1 (500 IOPS / 200 MB/s)."
  default     = "CEPH_1_perf1"
  validation {
    condition     = var.volume_type == "CEPH_1_perf1"
    error_message = "volume_type must stay CEPH_1_perf1, the only dc4-a type found in discovery."
  }
}
variable "floating_mtu" {
  type        = number
  description = "Floating/external network MTU from Horizon discovery (ext-floating1/ext-provider1: 8950). Private edge MTU stays private_mtu."
  default     = 8950
}

# The 4 GB versus 8 GB decision, required with no default. Both
# flavors are disk50 (PG + OpenBao + Stalwart + app on one root disk;
# disk20 is documented in infra/exit-f/README.md as too tight and is
# deliberately not selectable here) and both stay at or under the
# 8 GB price precondition (FAQ 2944: >=16 GB flavors triple from
# 2027-01-01). Exact flavor names are plan names until live dc4-a
# discovery confirms them; that confirmation is an apply gate.
variable "ram_gb" {
  type        = number
  description = "Node RAM: 4 (a2-ram4-disk50-perf1, 2 vCPU) or 8 (a4-ram8-disk50-perf1, 4 vCPU). No default: sizing is an explicit decision, see the sizing_breakdown output and infra/exit-f/README.md."
  validation {
    condition     = contains([4, 8], var.ram_gb)
    error_message = "ram_gb must be 4 or 8; every permanent node stays <= 8 GB RAM (2027 price precondition, FAQ 2944)."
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
variable "host_isolation_proof_ref" {
  type        = string
  description = "Reference to the CI/staging proof that rout and rout-admin are isolated on one host (own Linux namespaces + Landlock + seccomp, vault KEK absent from admin, single-role nftables/harden-node ruleset). The 1-node topology is wired here; that host proof is not, so naming it is an apply gate, never a formality."
  validation {
    condition     = length(trimspace(var.host_isolation_proof_ref)) >= 8
    error_message = "host_isolation_proof_ref is required: no apply until the 1-node namespace/Landlock/seccomp isolation proof exists and is referenced."
  }
}
variable "edge_ipv6_cidr" {
  type        = string
  description = "Tenant IPv6 prefix from the ticket answer."
  validation {
    condition     = can(cidrhost(var.edge_ipv6_cidr, 1)) && strcontains(var.edge_ipv6_cidr, ":")
    error_message = "edge_ipv6_cidr must be a valid IPv6 CIDR from the ticket answer."
  }
  validation {
    condition     = !startswith(lower(var.edge_ipv6_cidr), "2001:db8:") && !startswith(lower(var.edge_ipv6_cidr), "fe80:") && !startswith(lower(var.edge_ipv6_cidr), "fd")
    error_message = "edge_ipv6_cidr must be a routable tenant prefix, not documentation, link-local or ULA space."
  }
}
variable "ipv6_ra_mode" {
  type        = string
  description = "IPv6 RA mode from the ticket answer."
  validation {
    condition     = contains(["slaac", "dhcpv6-stateful", "dhcpv6-stateless"], var.ipv6_ra_mode)
    error_message = "ipv6_ra_mode must be the mode Infomaniak proved in the ticket answer."
  }
}
variable "ipv6_address_mode" {
  type        = string
  description = "IPv6 address mode from the ticket answer; must match ipv6_ra_mode on Neutron."
  validation {
    condition     = var.ipv6_address_mode == var.ipv6_ra_mode
    error_message = "ipv6_address_mode must match ipv6_ra_mode; Neutron requires address mode == RA mode."
  }
}
variable "floating_ipv6_pool" {
  type        = string
  description = "IPv6 floating IP pool from the ticket answer."
  validation {
    condition     = length(trimspace(var.floating_ipv6_pool)) > 0
    error_message = "floating_ipv6_pool is required from the ticket answer; AAAA parity needs a public IPv6 address."
  }
}
variable "floating_ipv4_pool" {
  type        = string
  description = "IPv4 floating IP pool (ext-floating1 verified 2026-12-12)."
  default     = "ext-floating1"
}
variable "external_network_name" {
  type        = string
  description = "Shared external network (ext-net1 verified 2026-12-12)."
  default     = "ext-net1"
}
variable "key_pair_name" {
  type        = string
  description = "Operator Ed25519 key pair name; break-glass/console only, SSH is never public."
  validation {
    condition     = length(trimspace(var.key_pair_name)) > 0
    error_message = "key_pair_name is required; there is no keyless apply."
  }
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
variable "dns_nameservers_v4" {
  type        = list(string)
  description = "Resolvers for the edge IPv4 subnet, parity with the network module defaults."
  default     = ["1.1.1.1", "9.9.9.9"]
}
variable "dns_nameservers_v6" {
  type        = list(string)
  description = "Resolvers for the edge IPv6 subnet, parity with IPv4."
  default     = ["2606:4700:4700::1111", "2620:fe::fe"]
}
variable "s3_endpoint" {
  type        = string
  description = "Infomaniak Ceph S3 endpoint (publicly reachable only from dc4-a; no private link, confirmed 2026-12-15)."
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
  validation {
    condition     = var.object_lock_days >= 30
    error_message = "Object Lock retention must be at least 30 days."
  }
}
variable "tags" {
  type        = map(string)
  description = "Common tags/metadata."
  default     = { project = "rout", phase = "single-sovereign", managed-by = "opentofu", ha = "none-single-node" }
}

# --- The dc4-a parameters that bind this shape, all required. ---
# edge_failover_mode and cinder_wal_type from exit-f do not exist
# here: one node has nothing to fail over to, and there are no
# Cinder volumes (root disk only, WAL on the root disk is the
# documented single-node compromise, backed up through the diode).
variable "private_mtu" {
  type        = number
  description = "Edge network MTU as answered by Infomaniak and measured on staging (DF ping). No default: 1500, 1450 and 9000 are all guesses until measured."
  validation {
    condition     = var.private_mtu >= 1280 && var.private_mtu <= 9000
    error_message = "private_mtu must be the measured value between 1280 and 9000."
  }
}
variable "hw_attestation_mode" {
  type        = string
  description = "vtpm2-quote or sev-snp, per the dc4-a answer on vTPM 2.0 / AMD SEV-SNP / Secure Boot. none-staging-only is rejected here too: the soak must prove the production boot path."
  validation {
    condition     = contains(["vtpm2-quote", "sev-snp"], var.hw_attestation_mode)
    error_message = "hw_attestation_mode must be vtpm2-quote or sev-snp; unattested single-node production is not selectable."
  }
}
variable "object_storage_cidrs" {
  type        = list(string)
  description = "Stable object-storage CIDRs for the egress diode, committed by Infomaniak in the ticket answer. Required and non-empty: backups without a diode do not start. On one node the diode is enforced per-process (host nftables + namespaces); the security group alone cannot tell PG/OpenBao/Stalwart egress from app egress, see main.tf."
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
  description = "Open SMTP port 25 in/out on the single node (shared edge+MX address). Required explicit decision after Infomaniak proves outbound TCP/25 and custom PTR in dc4-a; false keeps MX closed and mail on submission only."
}
