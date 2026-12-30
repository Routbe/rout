# ROUT / Delplanche — compute nodes, zero-SSH, cloud-init from templates/.
variable "project_name" { type = string }
variable "role" { type = string }
variable "image_id" { type = string }
variable "nodes" {
  type = list(object({ name = string, ram_mib = number, vcpu = number, disk_gib = number }))
}
variable "network_id" { type = string }
variable "security_group_id" { type = string }

# Flavor is resolved at apply gate from ram_mib/vcpu/disk_gib against the
# provider catalogue with the <=8192 MiB precondition re-checked there.
# No key_pair is declared anywhere: zero-SSH by construction.
resource "openstack_compute_instance_v2" "node" {
  for_each        = { for n in var.nodes : n.name => n }
  name            = each.value.name
  image_id        = var.image_id
  flavor_name     = "REPLACE_AT_APPLY_GATE_${each.value.ram_mib}mib_${each.value.vcpu}vcpu"
  security_groups = [var.security_group_id]
  user_data = templatefile("${path.module}/../../templates/cloud-init/${var.role}.yaml.tftpl", {
    hostname     = each.value.name
    project_name = var.project_name
    role         = var.role
  })
  metadata = {
    project = var.project_name
    role    = var.role
    managed = "opentofu-blueprint"
  }
  lifecycle {
    prevent_destroy = true
  }
}

output "node_ids" { value = { for k, v in openstack_compute_instance_v2.node : k => v.id } }
