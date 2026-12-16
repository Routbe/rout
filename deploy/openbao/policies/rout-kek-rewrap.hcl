# Policy: rout-kek-rewrap — key-rotation ceremony role, human-held.
#
# Attached only to a short-lived AppRole secret_id minted for a recorded
# rotation/rewrap ceremony (scripts/kek-rewrap.ts --rotate) and revoked at
# the end. Rewrap upgrades ciphertexts to the latest key version without
# ever exposing plaintext; this role deliberately has NO decrypt capability
# on any key, so a stolen ceremony credential cannot open stored material.
# Key creation and rotation themselves (transit/keys/<name> and
# transit/keys/<name>/rotate) stay with the break-glass admin ceremony.
# Design: docs/security/OPENBAO-TRANSIT.md.

path "transit/rewrap/rout-vault-seed" {
  capabilities = ["update"]
}
path "transit/rewrap/rout-profile-field" {
  capabilities = ["update"]
}
path "transit/rewrap/rout-psp" {
  capabilities = ["update"]
}
path "transit/rewrap/rout-support-credential" {
  capabilities = ["update"]
}
# Per-user ZK keys (db/0333): after a per-user key rotation the
# wrapped DEK is rewrapped to the new version of the SAME key —
# never under another key, which would move the shredding
# boundary. Rewrap-only, still no decrypt (denied below).
path "transit/rewrap/rout-user-*" {
  capabilities = ["update"]
}
# Read-only key metadata so the ceremony can prove which version is latest
# before and after a rotation. No key material is ever readable.
path "transit/keys/rout-vault-seed" {
  capabilities = ["read"]
}
path "transit/keys/rout-profile-field" {
  capabilities = ["read"]
}
path "transit/keys/rout-psp" {
  capabilities = ["read"]
}
path "transit/keys/rout-support-credential" {
  capabilities = ["read"]
}
path "transit/keys/rout-user-*" {
  capabilities = ["read"]
}

path "transit/decrypt/*" {
  capabilities = ["deny"]
}
path "transit/encrypt/*" {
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
