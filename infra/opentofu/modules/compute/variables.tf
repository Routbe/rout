variable "edge_network_id" {
  type        = string
  description = "Edge network id from the network module."
}
variable "app_network_id" {
  type        = string
  description = "App network id from the network module."
}
variable "data_network_id" {
  type        = string
  description = "Data network id from the network module."
}
variable "security_group_names" {
  type        = map(string)
  description = "One security group name per role (edge, data, witness, admin)."
  validation {
    condition     = alltrue([for role in ["edge", "data", "witness", "admin"] : contains(keys(var.security_group_names), role)])
    error_message = "security_group_names must define edge, data, witness and admin."
  }
}
variable "availability_zones" {
  type        = list(string)
  description = "Two separated zones for the HA pairs."
  default     = ["az-1", "az-2"]
  validation {
    condition     = length(var.availability_zones) == 2 && var.availability_zones[0] != var.availability_zones[1]
    error_message = "availability_zones must be exactly two different zones; a pair in one zone is not HA."
  }
}
variable "witness_availability_zone" {
  type        = string
  description = "Third zone for the etcd witness voter."
  default     = "az-3"
  validation {
    condition     = !contains(var.availability_zones, var.witness_availability_zone)
    error_message = "The witness must not share a zone with a data node."
  }
}
variable "image_id" {
  type        = string
  description = "Debian 12 bookworm image id (verified 2026-12-12); production uses the dm-verity image built from it."
  default     = "a86e7c97-8a0e-4f5b-847c-9b78f9f4b8f2"
}
variable "edge_flavor_name" {
  type        = string
  description = "Edge flavor; exact full name confirmed at plan time."
  default     = "a2-ram4-disk20-perf1"
}
variable "data_flavor_name" {
  type        = string
  description = "Data flavor; exact full name confirmed at plan time."
  default     = "a4-ram8-disk50-perf1"
}
variable "admin_flavor_name" {
  type        = string
  description = "Admin flavor; exact full name confirmed at plan time."
  default     = "a2-ram4-disk20-perf1"
}
variable "witness_flavor_name" {
  type        = string
  description = "Witness flavor; exact full name confirmed at plan time."
  default     = "a1-ram2-disk20-perf1"
}
variable "key_pair_name" {
  type        = string
  description = "Ed25519 key pair uploaded by the operator; break-glass/console only, SSH is never public."
  validation {
    condition     = length(trimspace(var.key_pair_name)) > 0
    error_message = "key_pair_name is required; there is no keyless apply."
  }
}
variable "db_volume_type" {
  type        = string
  description = "Volume type (CEPH_1_perf1 is the only type, verified 2026-12-12)."
  default     = "CEPH_1_perf1"
}
variable "db_volume_size_gb" {
  type        = number
  description = "DB volume size per data node."
  default     = 100
  validation {
    condition     = var.db_volume_size_gb >= 20
    error_message = "db_volume_size_gb must be at least 20."
  }
}
variable "user_data" {
  type        = map(string)
  description = "Rendered cloud-init per role (edge-1, edge-2, data-1, data-2, witness-1, admin-1, admin-2). No secrets."
  validation {
    condition = alltrue([for node in ["edge-1", "edge-2", "data-1", "data-2", "witness-1", "admin-1", "admin-2"] :
      contains(keys(var.user_data), node) && length(var.user_data[node]) > 0
    ])
    error_message = "user_data must render cloud-init for all seven nodes."
  }
}
variable "metadata" {
  type        = map(string)
  description = "Common instance metadata (environment, account label). No secrets."
  default     = {}
}
