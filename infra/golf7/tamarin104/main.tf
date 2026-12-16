# #104 composition-Tamarin ephemeral Swiss runner (Golf 7 kit).
# PLAN-ONLY in CI (mock provider, tofu test). No apply, no VM, EUR0
# until: Infomaniak Level 2 + dc4-a answers + explicit operator akkoord.
# Cost estimate at the 2027 a8-ram32 tariff (~EUR92.30/month):
# 90 minutes ~= EUR0.19 excl. VAT. The >=16 GB x3 price is irrelevant
# for a 90-minute one-shot; the <=8 GB guard binds permanent nodes.

locals {
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    deadman_minutes = var.deadman_minutes
    composition_ref = var.composition_ref
  })
}

resource "openstack_compute_instance_v2" "tamarin104" {
  count = var.enable_apply ? 1 : 0

  name        = "tamarin104-ephemeral"
  flavor_name = var.flavor_name
  image_name  = var.image_name
  key_pair    = var.key_pair
  user_data   = local.user_data

  # No floating IP, no security-group opening: outbound-only runner.
  # Artefacts leave over the operator-initiated export before deadman.
  network {
    name = var.network_name
  }

  metadata = {
    purpose          = "tamarin104-composition"
    deadman_minutes  = tostring(var.deadman_minutes)
    composition_ref  = var.composition_ref
    ephemeral        = "true"
    delete_after_use = "provider-side-delete-required"
  }

  lifecycle {
    precondition {
      condition     = var.image_name != "" && var.network_name != "" && var.key_pair != ""
      error_message = "image_name, network_name and key_pair must come from dc4 discovery before any apply."
    }
  }
}
