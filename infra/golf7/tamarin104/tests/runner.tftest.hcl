# Mock-provider plan-only proof: no cloud contact, no credentials,
# no apply. Proves the gate (0 resources by default), the enabled
# shape (exactly 1 runner, deadman in user_data + metadata) and the
# fail-closed preconditions.
mock_provider "openstack" {}

run "default_plans_zero_resources" {
  command = plan

  assert {
    condition     = length(openstack_compute_instance_v2.tamarin104) == 0
    error_message = "enable_apply=false must plan zero resources"
  }

  assert {
    condition     = output.deadman_minutes == 90
    error_message = "deadman must stay 90 minutes"
  }
}

run "enabled_plans_one_ephemeral_runner" {
  command = plan

  variables {
    enable_apply = true
    image_name   = "fixture-uefi-image"
    network_name = "fixture-network"
    key_pair     = "fixture-keypair"
  }

  assert {
    condition     = length(openstack_compute_instance_v2.tamarin104) == 1
    error_message = "enable_apply=true must plan exactly one runner"
  }

  assert {
    condition     = openstack_compute_instance_v2.tamarin104[0].flavor_name == "a8-ram32-disk50-perf1"
    error_message = "runner flavor must stay a8-ram32 class"
  }

  assert {
    condition     = strcontains(openstack_compute_instance_v2.tamarin104[0].user_data, "tamarin104-deadman")
    error_message = "cloud-init user_data must carry the deadman timer"
  }

  assert {
    condition     = openstack_compute_instance_v2.tamarin104[0].metadata["delete_after_use"] == "provider-side-delete-required"
    error_message = "provider-side delete requirement must stay in metadata"
  }
}

run "enabled_without_discovery_inputs_fails_closed" {
  command = plan

  variables {
    enable_apply = true
  }

  expect_failures = [
    openstack_compute_instance_v2.tamarin104,
  ]
}
