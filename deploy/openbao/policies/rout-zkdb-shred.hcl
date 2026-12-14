# rout-zkdb-shred: provision + crypto-shredding worker (CEILING-4).
# The only role that may create, configure or DELETE per-user Transit
# keys. Deletion is the crypto-shredding step of account deletion, so
# this role belongs to the purge worker alone, never to the running app
# and never to rout-admin. No encrypt/decrypt: the shredder never needs
# plaintext or DEKs.

path "transit/keys/rout-user-*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "transit/keys/rout-user-*/config" {
  capabilities = ["update"]
}
