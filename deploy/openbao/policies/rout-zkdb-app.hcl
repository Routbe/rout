# rout-zkdb-app: running app, ZK-database layer (CEILING-4).
# Encrypt/decrypt under per-user keys + blind-index HMAC, plus key
# create/read for provisioning. Deliberately NO config/delete: the app
# can never destroy or reconfigure a user key; that is
# rout-zkdb-shred's alone. A key created with weaker properties (e.g.
# exportable) is caught by provision's read-back verification, which
# refuses to register it — fail-closed, at worst a provisioning DoS.
# See docs/security/ZK-DATABASE.md.

path "transit/keys/rout-user-*" {
  capabilities = ["create", "read"]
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
