# Policy: rout-app — the public ROUT deployment (Phase 5, app-net only).
#
# Envelope encryption only: encrypt/decrypt on the four named, derived,
# non-exportable transit keys. No key administration, no rewrap (rotation
# is a ceremony), no KV, no database engine, no sys/ or auth/ access.
# Key names are fixed in src/lib/kek/kek-provider.server.ts; renaming a key
# means changing code and this policy in the same reviewed change.
# Design: docs/security/OPENBAO-TRANSIT.md.

path "transit/encrypt/rout-vault-seed" {
  capabilities = ["update"]
}
path "transit/decrypt/rout-vault-seed" {
  capabilities = ["update"]
}
path "transit/encrypt/rout-profile-field" {
  capabilities = ["update"]
}
path "transit/decrypt/rout-profile-field" {
  capabilities = ["update"]
}
path "transit/encrypt/rout-psp" {
  capabilities = ["update"]
}
path "transit/decrypt/rout-psp" {
  capabilities = ["update"]
}
path "transit/encrypt/rout-support-credential" {
  capabilities = ["update"]
}
path "transit/decrypt/rout-support-credential" {
  capabilities = ["update"]
}

# Explicit denies beat any future broad grant added by mistake. In
# particular the running app can never rewrap, rotate, export or delete a
# key, and can never reach another mount.
path "transit/rewrap/*" {
  capabilities = ["deny"]
}
path "transit/keys/*" {
  capabilities = ["deny"]
}
path "transit/export/*" {
  capabilities = ["deny"]
}
path "transit/backup/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
path "auth/*" {
  capabilities = ["deny"]
}
