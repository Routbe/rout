# ROUT / Delplanche — rout-prod-edge variables. Fail-closed defaults:
# a bare `tofu plan` with no tfvars creates and reads NOTHING.

variable "apply_enabled" {
  type        = bool
  default     = false
  description = "Fail-closed apply switch. false => every resource and data source is count=0. Flipping it is a reviewed change at the owner launch gate, never a CLI accident."
}

variable "launch_confirm_sha256" {
  type        = string
  default     = ""
  description = "Typed SHA-256 confirmation from launch-routmail.sh. Must equal bundle_sha256 before apply_enabled can take effect (launch_guard precondition)."
  validation {
    condition     = var.launch_confirm_sha256 == "" || can(regex("^[0-9a-f]{64}$", var.launch_confirm_sha256))
    error_message = "launch_confirm_sha256 must be empty or 64 lowercase hex chars."
  }
}

variable "bundle_sha256" {
  type        = string
  default     = ""
  description = "SHA-256 of the signed static bundle / manifest this edge generation serves."
  validation {
    condition     = var.bundle_sha256 == "" || can(regex("^[0-9a-f]{64}$", var.bundle_sha256))
    error_message = "bundle_sha256 must be empty or 64 lowercase hex chars."
  }
}

variable "edge_node_count" {
  type        = number
  default     = 1
  description = "Edge nodes: 1 (launch) or 2 (HA, anti-affinity). No other value is a reviewed topology."
  validation {
    condition     = contains([1, 2], var.edge_node_count)
    error_message = "edge_node_count must be 1 or 2."
  }
}

variable "region" {
  type        = string
  default     = ""
  description = "Infomaniak Public Cloud region; set at apply gate, never guessed."
}

variable "project_name" {
  type        = string
  default     = "rout-prod-edge"
  description = "OpenStack project. The provider credential must be scoped to this single project."
  validation {
    condition     = var.project_name == "rout-prod-edge"
    error_message = "This module only ever targets rout-prod-edge."
  }
}

variable "image_name" {
  type        = string
  default     = ""
  description = "Hardened image NAME (digest-pinned at build; mirror+Cosign+SBOM gate). Resolved by data lookup; UUIDs are never hardcoded."
}

variable "flavor_ram_mib" {
  type        = number
  default     = 4096
  description = "Flavor RAM shape for dynamic lookup. Hard ceiling 8192 MiB per continuous production node."
  validation {
    condition     = var.flavor_ram_mib >= 1024 && var.flavor_ram_mib <= 8192
    error_message = "flavor_ram_mib must be within [1024, 8192] (hard node ceiling)."
  }
}

variable "flavor_vcpus" {
  type    = number
  default = 2
  validation {
    condition     = var.flavor_vcpus >= 1 && var.flavor_vcpus <= 4
    error_message = "flavor_vcpus must be within [1, 4] for the edge role."
  }
}

variable "flavor_disk_gib" {
  type        = number
  default     = 20
  description = "Root disk is read-only dm-verity (uki/); state is RAM tmpfs, so disk stays minimal."
  validation {
    condition     = var.flavor_disk_gib >= 10 && var.flavor_disk_gib <= 40
    error_message = "flavor_disk_gib must be within [10, 40] for the stateless edge."
  }
}

variable "external_network_name" {
  type        = string
  default     = ""
  description = "External (floating IP) network NAME, resolved by data lookup at apply gate."
}

variable "network_cidr_v4" {
  type    = string
  default = "10.10.0.0/24"
}

variable "network_cidr_v6" {
  type    = string
  default = "fd10:10::/64"
}

variable "dns_resolver_v4" {
  type        = string
  default     = ""
  description = "Designated resolver only; no public fallback. Set at apply gate."
}

variable "dns_resolver_v6" {
  type        = string
  default     = ""
  description = "Designated v6 resolver only; no public fallback. Set at apply gate."
}

variable "acme_staging" {
  type        = bool
  default     = true
  description = "ACME staging-first. Production CA is a separate reviewed flip after staging issuance + sentinel PASS."
}

variable "site_domain" {
  type    = string
  default = "routmail.eu"
  validation {
    condition     = contains(["routmail.eu", "routpost.eu"], var.site_domain)
    error_message = "site_domain must be routmail.eu or routpost.eu (Profile A launch pair)."
  }
}
