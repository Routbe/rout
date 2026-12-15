# Policy: rout-db-lease — the per-node lease agent that holds the
# Swiss PG18 connection material (Exit C, NEON-EXIT-ENGINE.md).
#
# Exactly two capabilities, both 15-minute material:
#   1. issue a client certificate (CN = login role) from the
#      rout-db-client PKI role (ttl/max_ttl 900s in
#      infra/neon-exit/openbao-pki-db-role.json);
#   2. read the current OpenBao-rotated password of the login
#      roles (rotation_period 900s in
#      infra/neon-exit/openbao-database-static-roles.json).
# No transit, no sys, no auth, no other PKI role, no key export.
# A stolen lease-agent token buys at most 15 minutes of one factor
# and still needs the other; revocation is token revoke + waiting
# out the TTL, rehearsed like the admin-CA CRL drill.

path "pki_int/issue/rout-db-client" {
  capabilities = ["update"]
}

path "database/static-creds/rout_runtime_app" {
  capabilities = ["read"]
}
path "database/static-creds/rout_runtime_auth" {
  capabilities = ["read"]
}
path "database/static-creds/rout_runtime_system" {
  capabilities = ["read"]
}
path "database/static-creds/rout_admin" {
  capabilities = ["read"]
}
path "database/static-creds/rout_migrator" {
  capabilities = ["read"]
}
path "database/static-creds/replicator" {
  capabilities = ["read"]
}

path "transit/*" {
  capabilities = ["deny"]
}
path "pki_int/issue/*" {
  capabilities = ["deny"]
}
path "database/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
path "auth/*" {
  capabilities = ["deny"]
}
