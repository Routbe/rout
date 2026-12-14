# Mock-provider plan tests: no cloud contact, no credentials.
# The IPv6 prefix below is a test fixture only, never an allocation;
# a real apply requires the Q7 answer values.
mock_provider "openstack" {}
mock_provider "aws" {}

variables {
  q7_evidence_ref            = "TEST-ONLY-Q7-FIXTURE"
  edge_ipv6_cidr             = "2001:1600:16:99::/64"
  ipv6_ra_mode               = "dhcpv6-stateless"
  ipv6_address_mode          = "dhcpv6-stateless"
  floating_ipv6_pool         = "test-floating-v6"
  key_pair_name              = "test-keypair"
  wireguard_admin_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}

run "octavia_paired_dual_stack" {
  command = plan
  variables {
    dual_stack_mode = "octavia"
  }
  assert {
    condition     = output.dual_stack_mode == "octavia"
    error_message = "octavia mode must select the paired load balancers"
  }
  assert {
    condition     = length(output.public_ipv4_addresses) == 1 && length(output.public_ipv6_addresses) == 1
    error_message = "octavia mode must publish one A and one AAAA address"
  }
  assert {
    condition     = length(output.node_inventory) == 7
    error_message = "inventory must cover edge, data, witness and admin pairs"
  }
}

run "own_edge_dual_stack" {
  command = plan
  variables {
    dual_stack_mode = "own-edge"
  }
  assert {
    condition     = output.dual_stack_mode == "own-edge"
    error_message = "own-edge mode must select per-node floating IPs"
  }
  assert {
    condition     = length(output.public_ipv4_addresses) == 2 && length(output.public_ipv6_addresses) == 2
    error_message = "own-edge mode must publish two A and two AAAA addresses"
  }
}

run "ipv4_only_mode_rejected" {
  command = plan
  variables {
    dual_stack_mode = "ipv4-only"
  }
  expect_failures = [var.dual_stack_mode]
}

run "missing_q7_evidence_rejected" {
  command = plan
  variables {
    dual_stack_mode = "octavia"
    q7_evidence_ref = ""
  }
  expect_failures = [var.q7_evidence_ref]
}
