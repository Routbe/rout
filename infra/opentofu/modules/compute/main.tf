# 2-node HA pairs across separated zones, plus witness and a dedicated
# admin pair. No single node is the end state, and the admin surface
# never shares a host, process or secret file with the public app.
# Fixed IPs everywhere: internal DNS is /etc/hosts from cloud-init and
# HAProxy/Squid/nftables pin these addresses. No overlay network.
locals {
  edge_edge_ips  = ["10.10.1.11", "10.10.1.12"]
  edge_app_ips   = ["10.10.2.11", "10.10.2.12"]
  data_app_ips   = ["10.10.2.21", "10.10.2.22"]
  data_data_ips  = ["10.10.3.21", "10.10.3.22"]
  witness_app_ip = "10.10.2.31"
  admin_app_ips  = ["10.10.2.41", "10.10.2.42"]
}

# Anti-affinity per pair, not across all nodes.
resource "openstack_compute_servergroup_v2" "edge_anti_affinity" {
  name     = "rout-edge-anti-affinity"
  policies = ["anti-affinity"]
}
resource "openstack_compute_servergroup_v2" "data_anti_affinity" {
  name     = "rout-data-anti-affinity"
  policies = ["anti-affinity"]
}
resource "openstack_compute_servergroup_v2" "admin_anti_affinity" {
  name     = "rout-admin-anti-affinity"
  policies = ["anti-affinity"]
}

resource "openstack_compute_instance_v2" "edge" {
  count             = 2
  name              = "rout-edge-${count.index + 1}"
  image_id          = var.image_id
  flavor_name       = var.edge_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.availability_zones[count.index]
  scheduler_hints {
    group = openstack_compute_servergroup_v2.edge_anti_affinity.id
  }
  network {
    uuid        = var.edge_network_id
    fixed_ip_v4 = local.edge_edge_ips[count.index]
  }
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.edge_app_ips[count.index]
  }
  security_groups = [var.security_group_names["edge"]]
  user_data       = var.user_data["edge-${count.index + 1}"]
  metadata        = merge(var.metadata, { role = "edge", node = tostring(count.index + 1) })
}

resource "openstack_compute_instance_v2" "data" {
  count             = 2
  name              = "rout-data-${count.index + 1}"
  image_id          = var.image_id
  flavor_name       = var.data_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.availability_zones[count.index]
  scheduler_hints {
    group = openstack_compute_servergroup_v2.data_anti_affinity.id
  }
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.data_app_ips[count.index]
  }
  network {
    uuid        = var.data_network_id
    fixed_ip_v4 = local.data_data_ips[count.index]
  }
  security_groups = [var.security_group_names["data"]]
  user_data       = var.user_data["data-${count.index + 1}"]
  metadata        = merge(var.metadata, { role = "data", node = tostring(count.index + 1) })
}

resource "openstack_compute_instance_v2" "witness" {
  name              = "rout-witness-1"
  image_id          = var.image_id
  flavor_name       = var.witness_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.witness_availability_zone
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.witness_app_ip
  }
  security_groups = [var.security_group_names["witness"]]
  user_data       = var.user_data["witness-1"]
  metadata        = merge(var.metadata, { role = "etcd-witness" })
}

# Dedicated admin pair: app-net only, no public address, no edge-net
# attachment. The only inbound path is the mTLS-gated admin vhost on
# the edge Caddy pair proxying to port 3000 here.
resource "openstack_compute_instance_v2" "admin" {
  count             = 2
  name              = "rout-admin-${count.index + 1}"
  image_id          = var.image_id
  flavor_name       = var.admin_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.availability_zones[count.index]
  scheduler_hints {
    group = openstack_compute_servergroup_v2.admin_anti_affinity.id
  }
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.admin_app_ips[count.index]
  }
  security_groups = [var.security_group_names["admin"]]
  user_data       = var.user_data["admin-${count.index + 1}"]
  metadata        = merge(var.metadata, { role = "admin", node = tostring(count.index + 1) })
}

# DB data on dedicated volumes. Snapshots are not backups; pgBackRest
# WAL to Object-Lock storage is (storage module).
resource "openstack_blockstorage_volume_v3" "db" {
  count             = 2
  name              = "rout-db-${count.index + 1}"
  size              = var.db_volume_size_gb
  volume_type       = var.db_volume_type
  availability_zone = var.availability_zones[count.index]
}
resource "openstack_compute_volume_attach_v2" "db" {
  count       = 2
  instance_id = openstack_compute_instance_v2.data[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.db[count.index].id
}
