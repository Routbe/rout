# Mock-provider plan tests: no cloud contact, no credentials, EUR 0.
# Fixture values below are test-only shapes, never allocations or
# ticket answers; a real apply requires the INK-WZY-83648-794 values,
# Level 2 confirmation, a working credential route, live flavor-name
# discovery, the host isolation proof and explicit akkoord. A green
# mock plan proves topology shape and cost arithmetic only.
mock_provider "openstack" {}
mock_provider "aws" {}

variables {
  project_name               = "test-single-sovereign"
  application_credential_id  = "test-credential-id"
  ram_gb                     = 4
  q7_evidence_ref            = "TEST-ONLY-TICKET-FIXTURE"
  host_isolation_proof_ref   = "TEST-ONLY-ISOLATION-FIXTURE"
  edge_ipv6_cidr             = "2001:1600:16:99::/64"
  ipv6_ra_mode               = "dhcpv6-stateless"
  ipv6_address_mode          = "dhcpv6-stateless"
  floating_ipv6_pool         = "test-floating-v6"
  key_pair_name              = "test-keypair"
  wireguard_admin_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  private_mtu                = 1450
  hw_attestation_mode        = "vtpm2-quote"
  object_storage_cidrs       = ["185.0.0.0/16", "2001:1600::/32"]
  ipv6_mode                  = "dual-stack"
  mail_port25_enabled        = false
}

run "single_sovereign_4gb_topology_and_cost" {
  command = plan
  assert {
    condition     = length(output.node_inventory) == 1 && output.sizing_breakdown.nodes == 1
    error_message = "single_sovereign must plan exactly 1 node"
  }
  assert {
    condition     = output.sizing_breakdown.flavor == "a2-ram4-disk50-perf1" && output.sizing_breakdown.vcpu == 2 && output.sizing_breakdown.ram_gb == 4 && output.sizing_breakdown.root_disk_gb == 50 && output.sizing_breakdown.volumes_gib == 0 && output.sizing_breakdown.public_ipv4_count == 1
    error_message = "4 GB shape must be exact: a2-ram4-disk50-perf1, 2 vCPU, 4 GB RAM, 50 GB root, 0 volumes, 1 public IPv4"
  }
  assert {
    condition     = abs(output.sizing_breakdown.total_2027 - 13.79) < 0.01 && abs(output.sizing_breakdown.total_2026 - 12.21) < 0.01 && abs(output.sizing_breakdown.total_2027_incl_vat_be - 16.69) < 0.01
    error_message = "4 GB fixed cost must be EUR 13.79/month at 2027 compute rates (12.21 at 2026 rates, 16.69 incl. 21% BE VAT), 730h excl. VAT unless named"
  }
  assert {
    condition     = length(output.public_ipv4_addresses) == 1 && length(output.public_ipv6_addresses) == 1 && length(output.mail_public_addresses.ipv4) == 1 && length(output.mail_public_addresses.ipv6) == 1
    error_message = "one floating IPv4+IPv6 pair, shared by edge and MX, parity on both"
  }
  assert {
    condition     = output.quota_budget.instances_required == 1 && output.quota_budget.fits_level1_quota == true && output.quota_budget.credits_eur == 300
    error_message = "quota budget must show 1 instance fitting Level 1 and the EUR 300 credits without calling that a launch akkoord"
  }
  assert {
    condition     = output.single_sovereign_parameters.ha == "none-single-node" && output.single_sovereign_parameters.egress_diode_open == true
    error_message = "the no-HA trade-off and the open diode must be visible in the plan parameters"
  }
}

run "single_sovereign_8gb_topology_and_cost" {
  command = plan
  variables {
    ram_gb = 8
  }
  assert {
    condition     = length(output.node_inventory) == 1 && output.sizing_breakdown.nodes == 1
    error_message = "8 GB is the same 1-node topology with a bigger flavor, never a second node"
  }
  assert {
    condition     = output.sizing_breakdown.flavor == "a4-ram8-disk50-perf1" && output.sizing_breakdown.vcpu == 4 && output.sizing_breakdown.ram_gb == 8 && output.sizing_breakdown.root_disk_gb == 50 && output.sizing_breakdown.volumes_gib == 0 && output.sizing_breakdown.public_ipv4_count == 1
    error_message = "8 GB shape must be exact: a4-ram8-disk50-perf1, 4 vCPU, 8 GB RAM, 50 GB root, 0 volumes, 1 public IPv4"
  }
  assert {
    condition     = abs(output.sizing_breakdown.total_2027 - 20.67) < 0.01 && abs(output.sizing_breakdown.total_2026 - 17.50) < 0.01 && abs(output.sizing_breakdown.total_2027_incl_vat_be - 25.02) < 0.01
    error_message = "8 GB fixed cost must be EUR 20.67/month at 2027 compute rates (17.50 at 2026 rates, 25.02 incl. 21% BE VAT), 730h excl. VAT unless named"
  }
  assert {
    condition     = output.quota_budget.vcpu_required == 4 && output.quota_budget.ram_gb_required == 8 && output.quota_budget.fits_level1_quota == true
    error_message = "8 GB shape must still fit the verified Level 1 quota"
  }
}

run "ram_above_8gb_rejected" {
  command = plan
  variables {
    ram_gb = 16
  }
  expect_failures = [var.ram_gb]
}

run "ram_2gb_rejected" {
  command = plan
  variables {
    ram_gb = 2
  }
  expect_failures = [var.ram_gb]
}

run "unattested_rejected" {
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

run "ipv6_mode_mismatch_rejected" {
  command = plan
  variables {
    ipv6_address_mode = "slaac"
  }
  expect_failures = [var.ipv6_address_mode]
}

run "documentation_ipv6_cidr_rejected" {
  command = plan
  variables {
    edge_ipv6_cidr = "2001:db8:16:99::/64"
  }
  expect_failures = [var.edge_ipv6_cidr]
}
