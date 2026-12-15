# Mock-provider plan tests: no cloud contact, no credentials.
# Fixture values below are test-only shapes, never allocations or
# ticket answers; a real apply requires the INK-WZY-83648-794 values.
mock_provider "openstack" {}
mock_provider "aws" {}

variables {
  project_name               = "test-exit-f"
  application_credential_id  = "test-credential-id"
  q7_evidence_ref            = "TEST-ONLY-TICKET-FIXTURE"
  edge_ipv6_cidr             = "2001:1600:16:99::/64"
  ipv6_ra_mode               = "dhcpv6-stateless"
  ipv6_address_mode          = "dhcpv6-stateless"
  floating_ipv6_pool         = "test-floating-v6"
  key_pair_name              = "test-keypair"
  wireguard_admin_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  sizing_profile             = "full_ha"
  dual_stack_mode            = "own-edge"
  edge_failover_mode         = "dns-active-active"
  private_mtu                = 1450
  hw_attestation_mode        = "vtpm2-quote"
  object_storage_cidrs       = ["185.0.0.0/16", "2001:1600::/32"]
  cinder_wal_type            = "CEPH_1_perf1"
  ipv6_mode                  = "dual-stack"
  mail_port25_enabled        = false
}

run "exit_f_topology" {
  command = plan
  assert {
    condition     = length(output.node_inventory) == 11
    error_message = "exit-f inventory must cover edge pair, 3 data, admin pair, 3 vault, 1 mail"
  }
  assert {
    condition     = length(output.public_ipv4_addresses) == 2 && length(output.public_ipv6_addresses) == 2
    error_message = "dns-active-active must publish two A and two AAAA addresses"
  }
  assert {
    condition     = output.pg_ha_policy.synchronous_mode_strict == true && output.pg_ha_policy.synchronous_commit == "remote_apply" && output.pg_ha_policy.fencing_mode == "watchdog-required"
    error_message = "strict sync, remote_apply and watchdog fencing are binding in exit-f too"
  }
  assert {
    condition     = output.exit_f_parameters.egress_diode_open == true
    error_message = "diode must be open to the pinned CIDRs in the exit-f shape"
  }
  assert {
    condition     = length(output.mail_public_addresses.ipv4) == 1 && length(output.mail_public_addresses.ipv6) == 1
    error_message = "mail MX must publish an IPv4+IPv6 floating pair"
  }
  assert {
    condition     = output.quota_budget.instances_required == 11 && output.quota_budget.level1_instances == 10
    error_message = "quota budget must show the Level 1 shortfall honestly"
  }
  assert {
    condition     = output.sizing_breakdown.profile == "full_ha" && output.sizing_breakdown.nodes == 11 && output.sizing_breakdown.vcpu == 28 && output.sizing_breakdown.ram_gb == 56 && output.sizing_breakdown.root_disk_gb == 310 && output.sizing_breakdown.volumes_gib == 610 && output.sizing_breakdown.public_ipv4_count == 4
    error_message = "full_ha breakdown must be exact: 11 nodes, 28 vCPU, 56 GB RAM, 310 GB root, 610 GiB volumes, 4 public IPv4"
  }
  assert {
    condition     = abs(output.sizing_breakdown.total_2027 - 181.57) < 0.01 && abs(output.sizing_breakdown.total_2026 - 159.32) < 0.01
    error_message = "full_ha fixed cost must be EUR 181.57/month at 2027 compute rates (159.32 at 2026 rates), 730h excl. VAT"
  }
}

run "lean_ha_same_topology_smaller_sizing" {
  command = plan
  variables {
    sizing_profile = "lean_ha"
  }
  assert {
    condition     = length(output.node_inventory) == 11 && output.sizing_breakdown.nodes == 11
    error_message = "lean_ha keeps the same 11-node HA topology; saving money never removes a quorum member"
  }
  assert {
    condition     = output.sizing_breakdown.vcpu == 16 && output.sizing_breakdown.ram_gb == 32 && output.sizing_breakdown.root_disk_gb == 220 && output.sizing_breakdown.volumes_gib == 290 && output.sizing_breakdown.public_ipv4_count == 4
    error_message = "lean_ha breakdown must be exact: 16 vCPU, 32 GB RAM, 220 GB root, 290 GiB volumes, 4 public IPv4"
  }
  assert {
    condition     = abs(output.sizing_breakdown.total_2027 - 107.56) < 0.01 && abs(output.sizing_breakdown.total_2026 - 94.83) < 0.01
    error_message = "lean_ha fixed cost must be EUR 107.56/month at 2027 compute rates (94.83 at 2026 rates), 730h excl. VAT"
  }
  assert {
    condition     = output.pg_ha_policy.synchronous_commit == "remote_apply" && output.pg_ha_policy.etcd_voter_count == 3
    error_message = "lean_ha keeps strict remote_apply and 3 etcd voters"
  }
}

run "unknown_sizing_profile_rejected" {
  command = plan
  variables {
    sizing_profile = "single_node_cheap"
  }
  expect_failures = [var.sizing_profile]
}

run "fip_api_move_single_pair" {
  command = plan
  variables {
    edge_failover_mode = "fip-api-move"
  }
  assert {
    condition     = length(output.public_ipv4_addresses) == 1 && length(output.public_ipv6_addresses) == 1
    error_message = "fip-api-move publishes one floating pair, moved by API on failure"
  }
}

run "quic_mode_keeps_parity" {
  command = plan
  variables {
    ipv6_mode = "dual-stack-udp443"
  }
  assert {
    condition     = output.exit_f_parameters.ipv6_mode == "dual-stack-udp443"
    error_message = "QUIC mode must be recorded in the plan parameters"
  }
}

run "unattested_production_rejected" {
  command = plan
  variables {
    hw_attestation_mode = "none-staging-only"
  }
  expect_failures = [var.hw_attestation_mode]
}

run "empty_diode_rejected" {
  command = plan
  variables {
    object_storage_cidrs = []
  }
  expect_failures = [var.object_storage_cidrs]
}

run "ipv4_only_diode_rejected" {
  command = plan
  variables {
    object_storage_cidrs = ["185.0.0.0/16"]
  }
  expect_failures = [var.object_storage_cidrs]
}

run "default_route_diode_rejected" {
  command = plan
  variables {
    object_storage_cidrs = ["0.0.0.0/0", "2001:1600::/32"]
  }
  expect_failures = [var.object_storage_cidrs]
}

run "ipv4_only_mode_rejected" {
  command = plan
  variables {
    ipv6_mode = "ipv4-only"
  }
  expect_failures = [var.ipv6_mode]
}

run "guessed_mtu_out_of_range_rejected" {
  command = plan
  variables {
    private_mtu = 576
  }
  expect_failures = [var.private_mtu]
}

run "mixed_failover_shape_rejected" {
  command = plan
  variables {
    edge_failover_mode = "octavia-paired"
  }
  expect_failures = [var.edge_failover_mode]
}

run "non_strict_pg_rejected" {
  command = plan
  variables {
    pg_synchronous_mode_strict = false
  }
  expect_failures = [var.pg_synchronous_mode_strict]
}
