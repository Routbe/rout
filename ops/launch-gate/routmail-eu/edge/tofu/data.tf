# ROUT / Delplanche — dynamic lookups only: image/flavor/external network
# are resolved by name/shape at the apply gate. 0 hardcoded UUIDs anywhere
# (enforced by tests/run_all.py). All data sources are count-gated so a
# plan with apply_enabled=false performs zero cloud reads.

data "openstack_images_image_v2" "edge" {
  count       = var.apply_enabled ? 1 : 0
  name        = var.image_name
  most_recent = false # exact name = exact digest-pinned build; never "latest"
}

data "openstack_compute_flavor_v2" "edge" {
  count     = var.apply_enabled ? 1 : 0
  ram       = var.flavor_ram_mib
  vcpus     = var.flavor_vcpus
  disk      = var.flavor_disk_gib
  is_public = true
}

data "openstack_networking_network_v2" "external" {
  count    = var.apply_enabled ? 1 : 0
  name     = var.external_network_name
  external = true
}
