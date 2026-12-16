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

# Gate G9 strict (2026-12-14): the plan must carry the strict policy,
# and every weaker value must fail variable validation. There is no
# selectable non-strict mode.
run "pg_strict_sync_policy" {
  command = plan
  variables {
    dual_stack_mode = "octavia"
  }
  assert {
    condition     = output.pg_ha_policy.synchronous_mode == true && output.pg_ha_policy.synchronous_mode_strict == true
    error_message = "strict synchronous replication must be on (gate G9)"
  }
  assert {
    condition     = output.pg_ha_policy.synchronous_commit == "remote_apply" && output.pg_ha_policy.synchronous_node_count == 1
    error_message = "commit ack must imply apply on the single synchronous standby"
  }
  assert {
    condition     = output.pg_ha_policy.failsafe_mode == false && output.pg_ha_policy.fencing_mode == "watchdog-required"
    error_message = "quorum loss must demote and watchdog fencing must be required"
  }
  assert {
    condition     = output.pg_ha_policy.etcd_voter_count == 3 && output.pg_ha_policy.etcd_quorum == 2
    error_message = "etcd must be 3 voters with quorum 2 (data-1, data-2, witness)"
  }
}

run "pg_non_strict_rejected" {
  command = plan
  variables {
    dual_stack_mode            = "octavia"
    pg_synchronous_mode_strict = false
  }
  expect_failures = [var.pg_synchronous_mode_strict]
}

run "pg_weak_synchronous_commit_rejected" {
  command = plan
  variables {
    dual_stack_mode       = "octavia"
    pg_synchronous_commit = "on"
  }
  expect_failures = [var.pg_synchronous_commit]
}

run "pg_fencing_off_rejected" {
  command = plan
  variables {
    dual_stack_mode = "octavia"
    pg_fencing_mode = "off"
  }
  expect_failures = [var.pg_fencing_mode]
}

run "pg_two_etcd_voters_rejected" {
  command = plan
  variables {
    dual_stack_mode     = "octavia"
    pg_etcd_voter_count = 2
  }
  expect_failures = [var.pg_etcd_voter_count]
}

# Exit F parameters on staging: defaults keep unproven capabilities
# closed, weaker or guessed values fail validation.
run "exit_f_defaults_closed" {
  command = plan
  variables {
    dual_stack_mode = "own-edge"
  }
  assert {
    condition     = output.exit_f_parameters.edge_failover_mode == "dns-active-active"
    error_message = "own-edge staging must derive dns-active-active failover"
  }
  assert {
    condition     = output.exit_f_parameters.egress_diode_open == false && output.exit_f_parameters.mail_port25_enabled == false
    error_message = "diode and port 25 stay closed on staging defaults"
  }
  assert {
    condition     = output.exit_f_parameters.hw_attestation_mode == "none-staging-only"
    error_message = "staging attestation default must be explicitly staging-only"
  }
}

run "exit_f_ipv4_only_rejected" {
  command = plan
  variables {
    dual_stack_mode = "own-edge"
    ipv6_mode       = "ipv4-only"
  }
  expect_failures = [var.ipv6_mode]
}

run "exit_f_port25_on_staging_rejected" {
  command = plan
  variables {
    dual_stack_mode     = "own-edge"
    mail_port25_enabled = true
  }
  expect_failures = [var.mail_port25_enabled]
}

run "exit_f_wide_diode_rejected" {
  command = plan
  variables {
    dual_stack_mode      = "own-edge"
    object_storage_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.object_storage_cidrs]
}
