# Mock-provider plan tests: no cloud contact, no credentials, EUR 0.
# Fixture values below are test-only shapes, never allocations or
# ticket answers; a real apply requires the INK-WZY-83648-794 values
# that still bind this shape, a working credential route, exact plan
# review, the host isolation proof and explicit GO/akkoord. Level 1
# quota is enough and flavor a4-ram8-disk50-perf1 / Debian 13 trixie
# / ext-net1 dual-stack are verified in Horizon 2026-12-16; that
# still authorizes no apply. A green mock plan proves topology
# shape and cost arithmetic only. Absence of floating-IP/private
# resources cannot be asserted by referencing them (that would not
# compile); it is proven by the zero counts in quota_budget /
# single_sovereign_parameters / sizing_breakdown below plus the
# resource inventory of main.tf.
mock_provider "openstack" {
  mock_data "openstack_networking_network_v2" {
    defaults = {
      id = "ext-net1-mock-network-id"
    }
  }
}
mock_provider "aws" {}

variables {
  project_name               = "test-single-sovereign"
  application_credential_id  = "test-credential-id"
  ram_gb                     = 4
  q7_evidence_ref            = "TEST-ONLY-TICKET-FIXTURE"
  host_isolation_proof_ref   = "TEST-ONLY-ISOLATION-FIXTURE"
  key_pair_name              = "test-keypair"
  wireguard_admin_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  # ext_net_mtu deliberately unset: the 1500 default (ext-net1,
  # Horizon 2026-12-16) is asserted below.
  hw_attestation_mode  = "vtpm2-quote"
  object_storage_cidrs = ["185.0.0.0/16", "2001:1600::/32"]
  ipv6_mode            = "dual-stack"
  mail_port25_enabled  = false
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
    error_message = "one direct ext-net1 IPv4+IPv6 pair (access_ip_v4/v6), shared by edge and MX, parity on both"
  }
  assert {
    condition     = data.openstack_networking_network_v2.external.name == "ext-net1" && length(openstack_compute_instance_v2.single.network) == 1 && one(openstack_compute_instance_v2.single.network).uuid == "ext-net1-mock-network-id"
    error_message = "the instance must attach directly to the existing ext-net1 network, exactly one network block, no tenant network in between"
  }
  assert {
    condition     = output.single_sovereign_parameters.network_topology == "direct-ext-net1" && output.single_sovereign_parameters.external_network_name == "ext-net1" && output.single_sovereign_parameters.ext_net_mtu == 1500 && output.single_sovereign_parameters.private_networks == 0 && output.single_sovereign_parameters.routers == 0 && output.single_sovereign_parameters.floating_ips == 0 && output.sizing_breakdown.network_topology == "direct-ext-net1" && output.sizing_breakdown.floating_ip_count == 0
    error_message = "Option B shape must be explicit in the plan: direct ext-net1, MTU 1500 default, zero private networks, routers and floating IPs"
  }
  assert {
    condition     = output.quota_budget.instances_required == 1 && output.quota_budget.ports_required == 1 && output.quota_budget.networks_required == 0 && output.quota_budget.subnets_required == 0 && output.quota_budget.routers_required == 0 && output.quota_budget.floating_ips_required == 0 && output.quota_budget.fits_level1_quota == true && output.quota_budget.level2_needed == false && output.quota_budget.credits_eur == 300
    error_message = "quota budget must show 1 instance + 1 port, zero network/subnet/router/floating-IP quota, fitting Level 1 with no Level 2 wait, and the EUR 300 credits without calling that a launch akkoord"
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

run "ext_net_mtu_out_of_range_rejected" {
  command = plan
  variables {
    ext_net_mtu = 576
  }
  expect_failures = [var.ext_net_mtu]
}

run "non_ext_net1_network_rejected" {
  command = plan
  variables {
    external_network_name = "ext-floating1"
  }
  expect_failures = [var.external_network_name]
}
