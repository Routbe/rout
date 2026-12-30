# ROUT / Delplanche — WP5 OpenTofu blueprint. BLUEPRINT ONLY: no apply in this run.
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    openstack = {
      source  = "terraform-provider-openstack/openstack"
      version = "~> 2.0"
    }
  }
  # State: encrypted, versioned, Object-Lock backend in rout-worm-vault.
  # Backend block is intentionally left to the apply gate (owner supplies
  # endpoint/bucket); no credentials or endpoints are committed here.
}
