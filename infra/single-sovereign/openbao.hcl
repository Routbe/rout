# Optional profile only. Not a startup dependency; enabling it is a
# separate custody decision and never introduces manual Shamir into G0 boot.
storage "raft" { path = "/openbao/data" node_id = "rout-single-1" }
listener "tcp" { address = "127.0.0.1:8200" tls_disable = true }
api_addr = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
disable_mlock = false
