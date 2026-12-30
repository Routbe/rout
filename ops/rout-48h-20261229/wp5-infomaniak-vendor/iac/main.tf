# ROUT / Delplanche — 8 OpenStack projects: 1 existing read-only + 7 new empty.
# BLUEPRINT ONLY. Production gen59 frozen; 0 applies in this run.
# Project creation itself is an owner dashboard step (see ops/day1 checklist):
# OpenTofu manages resources INSIDE each project via a per-project provider
# alias bound to a single-project application credential (see rbac matrix).
# There is deliberately no provider that can see two projects at once.

# --- Existing staging: read-only reference, NEVER managed -------------------
# rout-staging / PCP-7C2W7G3 is referenced for inventory parity only.
# No resource, data-source mutation, or import block targets it.
locals {
  staging_ref = {
    name    = "rout-staging"
    ref     = "PCP-7C2W7G3"
    managed = false
  }
  managed_projects = [
    "rout-prod-edge",
    "rout-prod-core",
    "rout-prod-admin",
    "rout-prod-mail",
    "rout-prod-post",
    "rout-prod-connectors",
    "rout-worm-vault",
  ]
}

# One module instance per managed project. In the apply phase each instance
# is moved to its own state + provider alias (one credential, one project);
# they are composed here only so the blueprint validates as one graph.
module "edge" {
  source       = "./modules/project"
  project_name = "rout-prod-edge"
  role         = "edge"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.10.0.0/24"
  network_cidr_v6 = "fd10:10::/64"
  nodes = [
    { name = "edge-1", ram_mib = 4096, vcpu = 2, disk_gib = 40 },
    { name = "edge-2", ram_mib = 4096, vcpu = 2, disk_gib = 40 },
  ]
  public_tcp_ports = [80, 443]
  public_udp_ports = [443]
}

module "core" {
  source       = "./modules/project"
  project_name = "rout-prod-core"
  role         = "core"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.20.0.0/24"
  network_cidr_v6 = "fd10:20::/64"
  nodes = [
    { name = "core-1", ram_mib = 8192, vcpu = 4, disk_gib = 80 },
    { name = "core-2", ram_mib = 8192, vcpu = 4, disk_gib = 80 },
  ]
  public_tcp_ports = []
  public_udp_ports = []
}

module "admin" {
  source       = "./modules/project"
  project_name = "rout-prod-admin"
  role         = "admin"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.30.0.0/24"
  network_cidr_v6 = "fd10:30::/64"
  nodes            = [{ name = "admin-1", ram_mib = 4096, vcpu = 2, disk_gib = 40 }]
  public_tcp_ports = []
  public_udp_ports = []
}

module "mail" {
  source       = "./modules/project"
  project_name = "rout-prod-mail"
  role         = "mail"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.40.0.0/24"
  network_cidr_v6 = "fd10:40::/64"
  nodes = [
    { name = "mail-1", ram_mib = 8192, vcpu = 4, disk_gib = 120 },
    { name = "mail-2", ram_mib = 8192, vcpu = 4, disk_gib = 120 },
  ]
  public_tcp_ports = [25, 465, 587, 993]
  public_udp_ports = []
}

module "post" {
  source       = "./modules/project"
  project_name = "rout-prod-post"
  role         = "post"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.50.0.0/24"
  network_cidr_v6 = "fd10:50::/64"
  nodes            = [{ name = "post-1", ram_mib = 4096, vcpu = 2, disk_gib = 80 }]
  public_tcp_ports = []
  public_udp_ports = []
}

module "connectors" {
  source       = "./modules/project"
  project_name = "rout-prod-connectors"
  role         = "connectors"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.60.0.0/24"
  network_cidr_v6 = "fd10:60::/64"
  nodes            = [{ name = "conn-1", ram_mib = 8192, vcpu = 4, disk_gib = 80 }]
  public_tcp_ports = []
  public_udp_ports = []
}

module "worm_vault" {
  source       = "./modules/project"
  project_name = "rout-worm-vault"
  role         = "worm"
  region       = var.region
  image_id     = var.image_id
  network_cidr_v4 = "10.70.0.0/24"
  network_cidr_v6 = "fd10:70::/64"
  nodes            = [{ name = "worm-1", ram_mib = 4096, vcpu = 2, disk_gib = 200 }]
  public_tcp_ports = []
  public_udp_ports = []
}

output "staging_managed" {
  value       = local.staging_ref.managed
  description = "Must always be false: staging is a read-only reference."
}

output "managed_projects" {
  value = local.managed_projects
}
