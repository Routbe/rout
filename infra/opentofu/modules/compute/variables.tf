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
  description = "One security group name per role (edge, data, witness, admin, vault, mail)."
  validation {
    condition     = alltrue([for role in ["edge", "data", "witness", "admin"] : contains(keys(var.security_group_names), role)])
    error_message = "security_group_names must define edge, data, witness and admin."
  }
  validation {
    condition     = var.vault_node_count == 0 || length(lookup(var.security_group_names, "vault", "")) > 0
    error_message = "vault nodes require the vault security group from the network module."
  }
  validation {
    condition     = var.mail_node_count == 0 || length(lookup(var.security_group_names, "mail", "")) > 0
    error_message = "mail node requires the mail security group from the network module."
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
  description = "Rendered cloud-init per node (edge-1/2, data-1..3, witness-1, admin-1/2, vault-1..3, mail-1 as enabled). No secrets."
  validation {
    condition = alltrue([for node in concat(
      ["edge-1", "edge-2", "admin-1", "admin-2"],
      [for i in range(var.data_node_count) : "data-${i + 1}"],
      var.witness_enabled ? ["witness-1"] : [],
      [for i in range(var.vault_node_count) : "vault-${i + 1}"],
      [for i in range(var.mail_node_count) : "mail-${i + 1}"],
      ) : contains(keys(var.user_data), node) && length(var.user_data[node]) > 0
    ])
    error_message = "user_data must render cloud-init for every enabled node."
  }
}
variable "metadata" {
  type        = map(string)
  description = "Common instance metadata (environment, account label). No secrets."
  default     = {}
}

# --- Exit F topology parameters. Defaults reproduce the staging
# shape exactly (2 data + witness); the exit-f environment selects
# 3 data, 3 vault, 1 mail and no witness. Counts are validated to
# the only shapes the HA design supports: no 1-node or 2-vault
# half-states are selectable. ---
variable "data_node_count" {
  type        = number
  description = "PostgreSQL/Patroni/etcd data nodes: 2 (staging pair + witness) or 3 (Exit F, etcd voter per data node)."
  default     = 2
  validation {
    condition     = contains([2, 3], var.data_node_count)
    error_message = "data_node_count must be 2 or 3; strict sync needs a synchronous standby and etcd needs 3 voters."
  }
}
variable "vault_node_count" {
  type        = number
  description = "OpenBao Raft nodes: 0 (staging) or 3 (Exit F quorum). Raft with 1 or 2 voters is not selectable."
  default     = 0
  validation {
    condition     = contains([0, 3], var.vault_node_count)
    error_message = "vault_node_count must be 0 or 3 (Raft quorum)."
  }
}
variable "mail_node_count" {
  type        = number
  description = "Stalwart mail nodes: 0 (staging) or 1 (Exit F; mail HA is a later phase, backup diode covers restore)."
  default     = 0
  validation {
    condition     = contains([0, 1], var.mail_node_count)
    error_message = "mail_node_count must be 0 or 1."
  }
}
variable "witness_enabled" {
  type        = bool
  description = "Dedicated etcd witness node. Required with 2 data nodes, retired with 3 (each data node votes)."
  default     = true
  validation {
    condition     = var.data_node_count == 3 || var.witness_enabled
    error_message = "2 data nodes require the witness etcd voter; quorum is not optional."
  }
}
variable "zones" {
  type        = list(string)
  description = "Three separated zones for data/vault trios (az-1/2/3 verified selectable 2026-12-12; anti-affinity behaviour is a ticket question)."
  default     = ["az-1", "az-2", "az-3"]
  validation {
    condition     = length(var.zones) == 3 && length(distinct(var.zones)) == 3
    error_message = "zones must be exactly three different zones; a trio in fewer zones is not HA."
  }
}
variable "vault_flavor_name" {
  type        = string
  description = "Vault flavor; exact full name confirmed at plan time."
  default     = "a2-ram4-disk20-perf1"
}
variable "mail_flavor_name" {
  type        = string
  description = "Mail flavor; exact full name confirmed at plan time."
  default     = "a2-ram4-disk20-perf1"
}
variable "cinder_wal_type" {
  type        = string
  description = "Cinder volume type for the dedicated WAL volumes, from the ticket answer. CEPH_1_perf1 is the only type verified 2026-12-12 and stays the staging default until Infomaniak names a better WAL type."
  default     = "CEPH_1_perf1"
  validation {
    condition     = length(trimspace(var.cinder_wal_type)) > 0
    error_message = "cinder_wal_type must name a real volume type from the ticket answer."
  }
}
variable "wal_volume_size_gb" {
  type        = number
  description = "Dedicated WAL volume size per data node, separate from the DB volume so WAL fsync latency is isolated."
  default     = 50
  validation {
    condition     = var.wal_volume_size_gb >= 20
    error_message = "wal_volume_size_gb must be at least 20."
  }
}
variable "vault_volume_size_gb" {
  type        = number
  description = "OpenBao Raft data volume size per vault node."
  default     = 20
  validation {
    condition     = var.vault_volume_size_gb >= 10
    error_message = "vault_volume_size_gb must be at least 10."
  }
}
variable "mail_volume_size_gb" {
  type        = number
  description = "Stalwart mail store volume size."
  default     = 100
  validation {
    condition     = var.mail_volume_size_gb >= 20
    error_message = "mail_volume_size_gb must be at least 20."
  }
}

variable "mail_floating_ipv4_pool" {
  type        = string
  description = "IPv4 floating IP pool for the mail node MX address. Empty creates no floating IP (staging)."
  default     = ""
}
variable "mail_floating_ipv6_pool" {
  type        = string
  description = "IPv6 floating IP pool for the mail node MX address, parity with IPv4."
  default     = ""
  validation {
    condition     = (var.mail_floating_ipv4_pool == "") == (var.mail_floating_ipv6_pool == "")
    error_message = "mail floating IPs come as an IPv4+IPv6 pair or not at all; MX parity is binding."
  }
}
