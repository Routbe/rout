terraform {
  required_version = ">= 1.10.0, < 2.0.0"
  required_providers {
    openstack = {
      source  = "terraform-provider-openstack/openstack"
      version = "3.5.1"
    }
  }
  # No backend on purpose: ephemeral one-shot runner, local state file
  # that is destroyed with the runner. Never point this at the staging
  # or exit-f state.
}
