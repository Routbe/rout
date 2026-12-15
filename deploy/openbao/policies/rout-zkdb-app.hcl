# rout-zkdb-app: running app, ZK-database layer (CEILING-4).
# Encrypt/decrypt under per-user keys + blind-index HMAC, plus
# read-only key metadata for provision read-back verification.
# Key CREATION belongs to the provision/shred worker
# (rout-zkdb-shred): the Transit create-key endpoint requires the
# update capability, and an update grant on transit/keys/rout-user-*
# would also match the /config and /rotate sub-paths (glob prefix
# matching; an explicit deny there does not win — proven against a
# real OpenBao in the neon-exit CI), letting a compromised app
# reconfigure or rotate every user key. Read-only here keeps that
# boundary exact: the app can never create, reconfigure, rotate or
# destroy a user key. Provisioning therefore pre-creates the key
# under the provision/shred role, then the app wraps + registers
# the DEK; if the key is absent the app fails closed.
# See docs/security/ZK-DATABASE.md.

path "transit/keys/rout-user-*" {
  capabilities = ["read"]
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
