# OpenBao deployment files (Phase 5, not deployed)

Policies for the Transit envelope-encryption integration. Design, key
creation parameters, rotation/rewrap ceremony and migration path:
`docs/security/OPENBAO-TRANSIT.md`.

- `policies/rout-app.hcl` — public deployment: encrypt/decrypt on the four
  named transit keys only.
- `policies/rout-admin.hcl` — admin deployment: no grants, whole transit
  mount denied. The vault KEK stays strictly out of rout-admin.
- `policies/rout-kek-rewrap.hcl` — human-held rotation ceremony: rewrap +
  key metadata read, never decrypt.

Nothing here is applied anywhere. The OpenBao server itself (3-node Raft,
Shamir 5/3, app-net only) is configured in `infra/secrets/openbao/`;
these policies are
loaded during the activation ceremony under the owner's akkoord, together
with the signer and dynamic-DB policies from that staging design.
