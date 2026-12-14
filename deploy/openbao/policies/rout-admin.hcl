# Policy: rout-admin — the admin deployment (rout.dlp.li / Phase 5 admin
# profile). The vault KEK stays strictly out of the admin deployment: this
# policy grants NO transit path at all and explicitly denies the whole
# transit mount, so even a future broad grant cannot hand the admin role
# the vault-seed, profile-field, PSP or support-credential keys.
#
# The admin deployment holds no ROUT_VAULT_KEK and no PSP_ENCRYPTION_KEY
# (enforced at build time by scripts/release-config.ts and at runtime by
# src/lib/kek/kek-provider.server.ts, which refuses every KEK purpose in
# admin mode). Passkey sign-in needs no KEK and is unaffected.
# Design: docs/security/OPENBAO-TRANSIT.md.

# No grants at all: the admin role needs nothing from OpenBao. If a future
# admin feature needs a non-KEK secret, it gets its own named path here in
# a reviewed change — never a transit path.
path "transit/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
path "auth/*" {
  capabilities = ["deny"]
}
