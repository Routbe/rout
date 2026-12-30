# ROUT / Delplanche — rout-prod-edge OpenTofu. DECLARATIVE ONLY.
# Production gen59 frozen; apply_enabled=false fail-closed (variables.tf).
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    openstack = {
      source  = "terraform-provider-openstack/openstack"
      version = "~> 2.0"
    }
  }
  # Backend intentionally unset: encrypted, versioned, Object-Lock state
  # backend is supplied at the apply gate. No endpoint/credential in git.
}
