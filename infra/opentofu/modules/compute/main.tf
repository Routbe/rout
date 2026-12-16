# 2-node HA pairs across separated zones, plus witness and a dedicated
# admin pair. No single node is the end state, and the admin surface
# never shares a host, process or secret file with the public app.
# Fixed IPs everywhere: internal DNS is /etc/hosts from cloud-init and
# HAProxy/Squid/nftables pin these addresses. No overlay network.
locals {
  edge_edge_ips  = ["10.10.1.11", "10.10.1.12"]
  edge_app_ips   = ["10.10.2.11", "10.10.2.12"]
  data_app_ips   = ["10.10.2.21", "10.10.2.22", "10.10.2.23"]
  data_data_ips  = ["10.10.3.21", "10.10.3.22", "10.10.3.23"]
  witness_app_ip = "10.10.2.31"
  admin_app_ips  = ["10.10.2.41", "10.10.2.42"]
  vault_app_ips  = ["10.10.2.51", "10.10.2.52", "10.10.2.53"]
  mail_edge_ip   = "10.10.1.61"
  mail_app_ip    = "10.10.2.61"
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
resource "openstack_compute_servergroup_v2" "vault_anti_affinity" {
  count    = var.vault_node_count > 0 ? 1 : 0
  name     = "rout-vault-anti-affinity"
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
  count             = var.data_node_count
  name              = "rout-data-${count.index + 1}"
  image_id          = var.image_id
  flavor_name       = var.data_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.zones[count.index]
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
  count             = var.witness_enabled ? 1 : 0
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
  count             = var.data_node_count
  name              = "rout-db-${count.index + 1}"
  size              = var.db_volume_size_gb
  volume_type       = var.db_volume_type
  availability_zone = var.zones[count.index]
}
resource "openstack_compute_volume_attach_v2" "db" {
  count       = var.data_node_count
  instance_id = openstack_compute_instance_v2.data[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.db[count.index].id
}

# Dedicated WAL volumes: WAL fsync is the commit-latency path under
# strict remote_apply, so it never shares a volume (or its queue)
# with the data files. The volume type is the cinder_wal_type ticket
# answer; until Infomaniak names a better type it is the verified
# CEPH_1_perf1, recorded as such rather than assumed optimal.
resource "openstack_blockstorage_volume_v3" "wal" {
  count             = var.data_node_count
  name              = "rout-wal-${count.index + 1}"
  size              = var.wal_volume_size_gb
  volume_type       = var.cinder_wal_type
  availability_zone = var.zones[count.index]
}
resource "openstack_compute_volume_attach_v2" "wal" {
  count       = var.data_node_count
  instance_id = openstack_compute_instance_v2.data[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.wal[count.index].id
}

# OpenBao Raft trio: app-net only, one per zone, anti-affinity. No
# edge-net attachment, no public address; the API is reachable from
# the edge app pair only (network module), admin has no path here.
resource "openstack_compute_instance_v2" "vault" {
  count             = var.vault_node_count
  name              = "rout-vault-${count.index + 1}"
  image_id          = var.image_id
  flavor_name       = var.vault_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.zones[count.index]
  scheduler_hints {
    group = openstack_compute_servergroup_v2.vault_anti_affinity[0].id
  }
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.vault_app_ips[count.index]
  }
  security_groups = [var.security_group_names["vault"]]
  user_data       = var.user_data["vault-${count.index + 1}"]
  metadata        = merge(var.metadata, { role = "vault", node = tostring(count.index + 1) })
}
resource "openstack_blockstorage_volume_v3" "vault" {
  count             = var.vault_node_count
  name              = "rout-vault-data-${count.index + 1}"
  size              = var.vault_volume_size_gb
  volume_type       = var.db_volume_type
  availability_zone = var.zones[count.index]
}
resource "openstack_compute_volume_attach_v2" "vault" {
  count       = var.vault_node_count
  instance_id = openstack_compute_instance_v2.vault[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.vault[count.index].id
}

# Stalwart mail node: edge-net for MX/submission/IMAPS, app-net for
# submission from the app and management. Backup egress is the
# object-storage diode only (network module).
resource "openstack_compute_instance_v2" "mail" {
  count             = var.mail_node_count
  name              = "rout-mail-1"
  image_id          = var.image_id
  flavor_name       = var.mail_flavor_name
  key_pair          = var.key_pair_name
  availability_zone = var.zones[0]
  network {
    uuid        = var.edge_network_id
    fixed_ip_v4 = local.mail_edge_ip
  }
  network {
    uuid        = var.app_network_id
    fixed_ip_v4 = local.mail_app_ip
  }
  security_groups = [var.security_group_names["mail"]]
  user_data       = var.user_data["mail-1"]
  metadata        = merge(var.metadata, { role = "mail", node = "1" })
}
resource "openstack_blockstorage_volume_v3" "mail" {
  count             = var.mail_node_count
  name              = "rout-mail-store-1"
  size              = var.mail_volume_size_gb
  volume_type       = var.db_volume_type
  availability_zone = var.zones[0]
}
resource "openstack_compute_volume_attach_v2" "mail" {
  count       = var.mail_node_count
  instance_id = openstack_compute_instance_v2.mail[count.index].id
  volume_id   = openstack_blockstorage_volume_v3.mail[count.index].id
}

# Mail MX floating pair: published as mx A+AAAA together, removed
# together. PTR/rDNS on these addresses is the mail_port25 ticket
# proof; without it port 25 stays closed in the security group.
data "openstack_networking_port_v2" "mail_public" {
  count      = var.mail_node_count > 0 && var.mail_floating_ipv4_pool != "" ? 1 : 0
  device_id  = openstack_compute_instance_v2.mail[0].id
  network_id = var.edge_network_id
}
resource "openstack_networking_floatingip_v2" "mail_v4" {
  count = var.mail_node_count > 0 && var.mail_floating_ipv4_pool != "" ? 1 : 0
  pool  = var.mail_floating_ipv4_pool
}
resource "openstack_networking_floatingip_v2" "mail_v6" {
  count = var.mail_node_count > 0 && var.mail_floating_ipv6_pool != "" ? 1 : 0
  pool  = var.mail_floating_ipv6_pool
}
resource "openstack_networking_floatingip_associate_v2" "mail_v4" {
  count       = var.mail_node_count > 0 && var.mail_floating_ipv4_pool != "" ? 1 : 0
  floating_ip = openstack_networking_floatingip_v2.mail_v4[0].address
  port_id     = data.openstack_networking_port_v2.mail_public[0].id
}
resource "openstack_networking_floatingip_associate_v2" "mail_v6" {
  count       = var.mail_node_count > 0 && var.mail_floating_ipv6_pool != "" ? 1 : 0
  floating_ip = openstack_networking_floatingip_v2.mail_v6[0].address
  port_id     = data.openstack_networking_port_v2.mail_public[0].id
}
