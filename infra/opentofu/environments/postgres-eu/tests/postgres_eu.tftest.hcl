# Mock-provider plan tests: no cloud contact, no credentials, EUR 0.
# Fixture values are test-only shapes, never allocations or ticket
# answers; a real apply requires the fase GO, a working scoped
# credential route, exact plan review and the pre-apply gate.
# A green mock plan proves topology shape only: private-only DB
# node, 0 public 5432/6432, perf1 start, perf2 gated on ticket
# INK-WZY-83648-794. Absence of floating-IP resources cannot be
# asserted by referencing them (that would not compile); it is
# proven by the zero counts in topology/quota_budget below plus
# the resource inventory of main.tf and the static blueprint test.
mock_provider "openstack" {
  mock_data "openstack_networking_network_v2" {
    defaults = {
      id = "ext-net1-mock-network-id"
    }
  }
}

variables {
  project_name              = "test-postgres-eu"
  application_credential_id = "test-credential-id"
  go_evidence_ref           = "TEST-ONLY-GO-FIXTURE"
  ram_gb                    = 8
  key_pair_name             = "test-keypair"
  # data_volume_type deliberately unset: the CEPH_1_perf1 start
  # default is asserted below.
}

run "private_only_db_node_on_perf1" {
  command = plan
  assert {
    condition     = length(output.node_inventory) == 1 && output.topology.nodes == 1 && output.sizing_breakdown.flavor == "a4-ram8-disk50-perf1" && output.sizing_breakdown.ram_gb == 8
    error_message = "postgres-eu must plan exactly 1 DB node, a4-ram8-disk50-perf1 at the 8 GiB blueprint start"
  }
  assert {
    condition     = length(openstack_compute_instance_v2.db.network) == 1 && one(openstack_compute_instance_v2.db.network).fixed_ip_v4 == "10.10.4.21"
    error_message = "the DB instance must have exactly one network block, the private rout-db-net address 10.10.4.21, never ext-net1"
  }
  assert {
    condition     = output.topology.private_networks == 1 && output.topology.floating_ips == 0 && output.topology.public_ips == 0 && output.topology.public_5432 == false && output.topology.public_6432 == false && output.topology.ssh_ingress == false
    error_message = "topology must stay private-only: 0 floating/public IPs, 0 public 5432/6432, no SSH ingress"
  }
  assert {
    condition     = openstack_networking_secgroup_rule_v2.ingress_pgbouncer.remote_ip_prefix == "10.10.4.11/32" && openstack_networking_secgroup_rule_v2.ingress_pgbouncer.port_range_min == 6432 && openstack_networking_secgroup_rule_v2.ingress_postgres.remote_ip_prefix == "10.10.4.11/32" && openstack_networking_secgroup_rule_v2.ingress_postgres.port_range_min == 5432
    error_message = "ingress 6432/5432 must be scoped to the v9 private address 10.10.4.11/32 only"
  }
  assert {
    condition     = openstack_networking_secgroup_v2.db.delete_default_rules == true && openstack_networking_subnet_v2.db.cidr == "10.10.4.0/24" && openstack_networking_subnet_v2.db.ip_version == 4
    error_message = "security group must delete default rules and the subnet must stay the pinned IPv4 private /24"
  }
  assert {
    condition     = output.data_volume.volume_type == "CEPH_1_perf1" && output.data_volume.size_gib == 20 && output.data_volume.perf2_ticket == "INK-WZY-83648-794" && output.data_volume.perf2_gate_open == true
    error_message = "data volume must start on CEPH_1_perf1 at 20 GiB with the perf2 ticket gate recorded"
  }
  assert {
    condition     = output.quota_budget.instances_required == 1 && output.quota_budget.networks_required == 1 && output.quota_budget.routers_required == 1 && output.quota_budget.floating_ips_required == 0 && output.quota_budget.volumes_required == 1
    error_message = "quota budget must show 1 instance/network/router/volume and zero floating IPs"
  }
  assert {
    condition     = output.topology.database_url_state == "neon-until-cutover-generation"
    error_message = "DATABASE_URL stays on Neon until the cutover generation; this environment never switches it"
  }
}

run "perf2_without_ticket_activation_is_refused" {
  command = plan
  variables {
    data_volume_type = "CEPH_1_perf2"
  }
  expect_failures = [
    openstack_blockstorage_volume_v3.data,
  ]
}

run "perf2_with_ticket_activation_plans" {
  command = plan
  variables {
    data_volume_type     = "CEPH_1_perf2"
    perf2_activation_ref = "TEST-ONLY-INK-WZY-83648-794-FIXTURE"
  }
  assert {
    condition     = output.data_volume.volume_type == "CEPH_1_perf2" && output.data_volume.perf2_gate_open == true && output.topology.public_5432 == false
    error_message = "with the ticket activation reference, perf2 plans and the private-only topology is unchanged"
  }
}

run "ram_above_8gb_is_refused" {
  command = plan
  variables {
    ram_gb = 16
  }
  expect_failures = [
    var.ram_gb,
  ]
}

run "unknown_volume_type_is_refused" {
  command = plan
  variables {
    data_volume_type = "CEPH_1_perf3"
  }
  expect_failures = [
    var.data_volume_type,
  ]
}

run "missing_go_reference_is_refused" {
  command = plan
  variables {
    go_evidence_ref = "  "
  }
  expect_failures = [
    var.go_evidence_ref,
  ]
}
