# rout-zkdb-app: running app, ZK-database layer (CEILING-4).
# Encrypt/decrypt under per-user keys + blind-index HMAC, plus key
# provisioning. The Transit create-key endpoint requires the update
# capability (create alone is refused by a real OpenBao — proven in
# the neon-exit CI), so update is granted on the key path itself;
# deliberately NO config path and NO delete capability: the app can
# never destroy a user key or reconfigure it through
# keys/<name>/config, that is rout-zkdb-shred's alone. A key
# created with weaker properties (e.g. exportable) is caught by
# provision's read-back verification, which refuses to register
# it — fail-closed, at worst a provisioning DoS.
# See docs/security/ZK-DATABASE.md.

path "transit/keys/rout-user-*" {
  capabilities = ["create", "read", "update"]
}

# The glob above also matches sub-paths, so the endpoints that
# would let the app reconfigure or rotate a user key are denied
# explicitly (deny wins over the glob grant).
path "transit/keys/rout-user-*/config" {
  capabilities = ["deny"]
}
path "transit/keys/rout-user-*/rotate" {
  capabilities = ["deny"]
}
path "transit/keys/rout-user-*/trim" {
  capabilities = ["deny"]
}

path "transit/encrypt/rout-user-*" {
  capabilities = ["update"]
}

path "transit/decrypt/rout-user-*" {
  capabilities = ["update"]
}

path "transit/hmac/rout-blind-index" {
  capabilities = ["update"]
}
