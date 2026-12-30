# ROUT / Delplanche
variable "project_name" { type = string }
variable "role" {
  type = string
  validation {
    condition     = contains(["edge", "core", "admin", "mail", "post", "connectors", "worm"], var.role)
    error_message = "role must be one of the seven managed roles; staging is never a module instance."
  }
}
variable "region" { type = string }
variable "image_id" { type = string }
variable "network_cidr_v4" { type = string }
variable "network_cidr_v6" { type = string }
variable "nodes" {
  type = list(object({ name = string, ram_mib = number, vcpu = number, disk_gib = number }))
  validation {
    condition     = alltrue([for n in var.nodes : n.ram_mib <= 8192])
    error_message = "Hard ceiling: every continuous production node <= 8192 MiB RAM."
  }
  validation {
    condition     = length(var.nodes) >= 1
    error_message = "A managed project declares at least one node in the blueprint."
  }
}
variable "public_tcp_ports" {
  type    = list(number)
  default = []
  validation {
    condition     = !contains(var.public_tcp_ports, 22)
    error_message = "Zero-SSH: port 22 is never public (or open at all)."
  }
}
variable "public_udp_ports" {
  type    = list(number)
  default = []
}
