# Policy: rout-db-lease — the per-node lease agent that holds the
# Swiss PG18 connection material (Exit C, NEON-EXIT-ENGINE.md).
#
# Exactly three capabilities, all 15-minute material:
#   1. read DYNAMIC database credentials (default_ttl = max_ttl =
#      900s in infra/neon-exit/openbao-database-dynamic-roles.json);
#      every lease is a brand-new login that dies at expiry and is
#      dropped on revocation — there is no static login/password;
#   2. issue a client certificate (CN = that dynamic username)
#      from the rout-db-client PKI role (ttl/max_ttl 900s in
#      infra/neon-exit/openbao-pki-db-role.json);
#   3. renew/revoke its own leases.
# No transit, no other PKI role, no key export, no sys/auth beyond
# lease renewal/revocation. A stolen lease-agent token buys at
# most 15 minutes and still needs both factors to connect;
# revocation is token revoke + lease revoke, rehearsed like the
# admin-CA CRL drill.

path "database/creds/rout-runtime-app" {
  capabilities = ["read"]
}
path "database/creds/rout-runtime-auth" {
  capabilities = ["read"]
}
path "database/creds/rout-runtime-system" {
  capabilities = ["read"]
}
path "database/creds/rout-replicator" {
  capabilities = ["read"]
}

path "pki_int/issue/rout-db-client" {
  capabilities = ["update"]
}

path "sys/leases/renew" {
  capabilities = ["update"]
}
path "sys/leases/revoke" {
  capabilities = ["update"]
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
