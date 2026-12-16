variable "external_network_name" {
  type        = string
  description = "Shared external network name (Infomaniak ext-net1, verified 2026-12-12)."
  default     = "ext-net1"
}

variable "edge_ipv6_cidr" {
  type        = string
  description = "Tenant IPv6 prefix for the edge subnet, from the INK-WZY-83648-794 Q7 answer only. Never the shared ext-net1 prefix."
  validation {
    condition     = can(cidrhost(var.edge_ipv6_cidr, 1)) && strcontains(var.edge_ipv6_cidr, ":")
    error_message = "edge_ipv6_cidr must be a valid IPv6 CIDR from the Q7 ticket answer."
  }
  validation {
    condition     = !startswith(lower(var.edge_ipv6_cidr), "2001:db8:") && !startswith(lower(var.edge_ipv6_cidr), "fe80:") && !startswith(lower(var.edge_ipv6_cidr), "fd")
    error_message = "edge_ipv6_cidr must be a routable tenant prefix, not documentation, link-local or ULA space."
  }
}

variable "ipv6_ra_mode" {
  type        = string
  description = "IPv6 RA mode proven by Q7 (slaac, dhcpv6-stateful or dhcpv6-stateless). No silent default."
  validation {
    condition     = contains(["slaac", "dhcpv6-stateful", "dhcpv6-stateless"], var.ipv6_ra_mode)
    error_message = "ipv6_ra_mode must be the mode Infomaniak proved in the Q7 answer."
  }
}

variable "ipv6_address_mode" {
  type        = string
  description = "IPv6 address mode proven by Q7; must match ipv6_ra_mode on Neutron."
  validation {
    condition     = contains(["slaac", "dhcpv6-stateful", "dhcpv6-stateless"], var.ipv6_address_mode)
    error_message = "ipv6_address_mode must be the mode Infomaniak proved in the Q7 answer."
  }
}

variable "dns_nameservers_v4" {
  type        = list(string)
  description = "Resolvers for the edge IPv4 subnet only; app/data nets use the edge relay."
  default     = ["1.1.1.1", "9.9.9.9"]
}

variable "dns_nameservers_v6" {
  type        = list(string)
  description = "Resolvers for the edge IPv6 subnet, parity with IPv4."
  default     = ["2606:4700:4700::1111", "2620:fe::fe"]
}

variable "egress_proxy_port" {
  type        = number
  description = "Allowlisted WAL egress proxy port on the edge nodes."
  default     = 3128
  validation {
    condition     = var.egress_proxy_port > 1024 && var.egress_proxy_port < 65536
    error_message = "egress_proxy_port must be an unprivileged TCP port."
  }
}

variable "wal_egress_mode" {
  type        = string
  description = "allowlist-proxy (default design) or private-endpoint (only after Q6 proof)."
  default     = "allowlist-proxy"
  validation {
    condition     = contains(["allowlist-proxy", "private-endpoint"], var.wal_egress_mode)
    error_message = "wal_egress_mode must be allowlist-proxy or private-endpoint."
  }
}

variable "s3_private_endpoint_cidr" {
  type        = string
  description = "Real private S3 endpoint CIDR from the ticket answer; required in private-endpoint mode."
  default     = ""
  validation {
    condition     = var.wal_egress_mode != "private-endpoint" || (length(var.s3_private_endpoint_cidr) > 0 && can(cidrhost(var.s3_private_endpoint_cidr, 1)))
    error_message = "private-endpoint mode requires the real endpoint CIDR from the ticket answer."
  }
}

# --- Exit F parameters: every value below is a dc4-a ticket answer or
# a measured staging fact, never a guess baked into the module. ---
variable "private_mtu" {
  type        = number
  description = "MTU for the private app/data networks, measured on staging (DF ping / ip link) after the ticket answer. The 1500 default is the staging placeholder, not a claim about dc4-a."
  default     = 1500
  validation {
    condition     = var.private_mtu >= 1280 && var.private_mtu <= 9000
    error_message = "private_mtu must be between 1280 and 9000; measure it, do not guess it."
  }
}

variable "ipv6_mode" {
  type        = string
  description = "dual-stack (TCP parity, QUIC closed) or dual-stack-udp443 (adds UDP 443 ingress on both families after UDP proof). There is no IPv4-only value."
  default     = "dual-stack"
  validation {
    condition     = contains(["dual-stack", "dual-stack-udp443"], var.ipv6_mode)
    error_message = "ipv6_mode must be dual-stack or dual-stack-udp443; IPv4-only is not selectable."
  }
}

variable "object_storage_cidrs" {
  type        = list(string)
  description = "Stable object-storage CIDRs for the egress diode (TCP/443 only), from the ticket answer. Empty keeps the diode closed: no egress rule is created."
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

variable "vault_enabled" {
  type        = bool
  description = "Create the vault security group (3-node OpenBao Raft, app-net only)."
  default     = false
}

variable "mail_enabled" {
  type        = bool
  description = "Create the mail security group (Stalwart, edge-net plus app-net)."
  default     = false
}

variable "mail_port25_enabled" {
  type        = bool
  description = "Open SMTP port 25 in/out on the mail group. Only after Infomaniak proves outbound TCP/25 and custom PTR in dc4-a."
  default     = false
  validation {
    condition     = !var.mail_port25_enabled || var.mail_enabled
    error_message = "mail_port25_enabled requires mail_enabled; port 25 never opens on a node that is not the mail node."
  }
}
