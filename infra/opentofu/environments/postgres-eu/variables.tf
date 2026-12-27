# Pad A EU-PostgreSQL DB node, dc4-a. Every variable that can widen
# exposure is pinned by validation to the blueprint value; loosening
# one is a new decision with new evidence, not a tfvars edit.
# Design: docs/POSTGRES-EU-DC4A-BLUEPRINT.md. No apply without the
# fase-3 GO (go_evidence_ref), exact plan review and pre-apply gate.

variable "environment" {
  type        = string
  description = "Environment label. staging is the fase-2 rehearsal shape; production is the same one DB node after the rehearsal gates pass."
  default     = "staging"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}

variable "region" {
  type        = string
  description = "Infomaniak Public Cloud region. Pinned to dc4-a (Geneva, CH), same region and project as the v9 app node."
  default     = "dc4-a"
  validation {
    condition     = var.region == "dc4-a"
    error_message = "region is pinned to dc4-a; another region is a new sovereignty decision, not a variable change."
  }
}

variable "auth_url" {
  type        = string
  description = "Keystone identity URL (pub1; pub2 identity returns 503)."
  default     = "https://api.pub1.infomaniak.cloud/identity/v3"
}

variable "project_name" {
  type        = string
  description = "OpenStack project name; the DB node lives in the same project as v9 so the private network can attach to both."
}

variable "application_credential_id" {
  type        = string
  description = "Application credential id (not secret; secret via environment only). A working scoped credential route is itself an apply gate."
}

variable "go_evidence_ref" {
  type        = string
  description = "Reference to Jona's explicit GO for the fase this apply belongs to (rehearsal or production build). Empty means no GO and no apply; naming it is a gate, never a formality."
  validation {
    condition     = length(trimspace(var.go_evidence_ref)) > 0
    error_message = "go_evidence_ref must name the explicit GO for this apply; without it nothing is created."
  }
}

variable "availability_zone" {
  type        = string
  description = "Zone for the DB node and its data volume. az-1 matches the v9 app node (lowest app-to-DB latency, volume attach without AZ migration); another zone is a measured decision."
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
  description = "Debian 13 trixie, same image family as v9 (Horizon discovery 2026-12-16)."
  default     = "Debian 13 trixie"
}

variable "ram_gb" {
  type        = number
  description = "DB node RAM: 8 (a4-ram8-disk50-perf1, 4 vCPU) is the blueprint start; 4 (a2-ram4-disk50-perf1, 2 vCPU) only after a measured working set in rehearsal. No default: sizing is an explicit decision, and every permanent node stays at or under 8 GiB."
  validation {
    condition     = contains([4, 8], var.ram_gb)
    error_message = "ram_gb must be 4 or 8; every permanent node stays at or under 8 GiB RAM (2027 price precondition)."
  }
}

variable "data_volume_size_gb" {
  type        = number
  description = "LUKS2 data volume size in GiB. 20 is the start point for the current small database; the definitive size follows the fase-0 measurement (database size plus WAL growth plus spool headroom)."
  default     = 20
  validation {
    condition     = var.data_volume_size_gb >= 20 && var.data_volume_size_gb <= 500
    error_message = "data_volume_size_gb must be between 20 and 500; growth beyond that is a new sizing decision with measurements."
  }
}

variable "data_volume_type" {
  type        = string
  description = "Cinder volume type for the data volume. Start is CEPH_1_perf1 (500 IOPS / 200 MB/s, documented default). CEPH_1_perf2 (1000 IOPS / 400 MB/s) only after Infomaniak activates it for the project via ticket INK-WZY-83648-794; see perf2_activation_ref and the retype runbook."
  default     = "CEPH_1_perf1"
  validation {
    condition     = contains(["CEPH_1_perf1", "CEPH_1_perf2"], var.data_volume_type)
    error_message = "data_volume_type must be CEPH_1_perf1 (start) or CEPH_1_perf2 (only after ticket INK-WZY-83648-794 activation)."
  }
}

variable "perf2_activation_ref" {
  type        = string
  description = "Reference to the Infomaniak confirmation in ticket INK-WZY-83648-794 that CEPH_1_perf2 is active for this project, plus whether Cinder retype perf1 to perf2 is supported. Required before data_volume_type may be CEPH_1_perf2; empty keeps the node on perf1."
  default     = ""
}

variable "external_network_name" {
  type        = string
  description = "Existing shared external network used only as the router gateway for SNAT egress. The DB instance itself never attaches to it and gets no floating IP."
  default     = "ext-net1"
  validation {
    condition     = var.external_network_name == "ext-net1"
    error_message = "external_network_name is pinned to ext-net1 (router gateway only); the DB node never attaches to an external network."
  }
}

variable "key_pair_name" {
  type        = string
  description = "Operator Ed25519 key pair name; console break-glass only. There is no SSH security-group rule on any family, ever."
  validation {
    condition     = length(trimspace(var.key_pair_name)) > 0
    error_message = "key_pair_name must name the operator console key pair."
  }
}

variable "dns_nameservers" {
  type        = list(string)
  description = "Resolvers handed to the DB node by DHCP for egress lookups (Scaleway, kDrive, Debian mirror). Replace with the own-resolver proof from staging when it exists; the DB node never resolves client traffic."
  default     = ["9.9.9.9", "149.112.112.112"]
  validation {
    condition     = length(var.dns_nameservers) > 0
    error_message = "dns_nameservers must not be empty; egress backup and updates need name resolution."
  }
}

variable "tags" {
  type        = map(string)
  description = "Common tags/metadata."
  default     = { project = "rout", phase = "postgres-eu-pad-a", managed-by = "opentofu", ha = "none-single-db-node" }
}
