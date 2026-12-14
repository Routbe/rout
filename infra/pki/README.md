# Internal PKI: service mTLS CA and admin client CA

Two separate trust roots, never merged:

- **Service CA** (`rout-service-root` -> `rout-service-issuing`):
  internal mTLS for Postgres/PgBouncer (`sslmode=verify-full`, client
  certificate CN = database role: `rout_app`, `rout_admin`,
  `rout_omni_worker`, `rout_migrator`, `replicator`), Valkey, etcd and
  Patroni. Server leaves carry `serverAuth` only, client leaves
  `clientAuth` only, 90-day lifetime.
- **Admin client CA** (`rout-admin-root` -> `rout-admin-issuing`):
  the extra cryptographic gate on `rout.dlp.li`, on top of passkeys.
  Client certificates only, 30-day lifetime, keys hardware-backed
  where the platform supports it (sign a CSR from the token with
  `sign-admin-csr`; the private key never exists on a server). Caddy
  requires and verifies these certificates and allowlists the subject
  before the admin sign-in page is reachable. Revocation is CRL-based
  and rehearsed: `revoke` + `gencrl`, publish the CRL to both edge
  nodes, measure propagation.

Roots are offline (split custody with the age/KEK shares); only the
issuing intermediates live, encrypted, in the per-node SOPS files and
are decrypted to tmpfs. No private key is ever committed; the tool
refuses to write outside tmpfs unless `ROUT_PKI_ALLOW_DISK=1` is set
for tests. A certificate from one root must never verify against the
other; the test suite proves that negative.

```sh
rout-pki.sh init-service /run/rout-pki/service
rout-pki.sh init-admin   /run/rout-pki/admin
rout-pki.sh issue-service-server /run/rout-pki/service pgbouncer \
  pgbouncer.data.internal,rout-data-1.app.internal 10.10.2.21,10.10.2.22
rout-pki.sh issue-service-client /run/rout-pki/service rout_admin
rout-pki.sh sign-admin-csr /run/rout-pki/admin admin.csr jona
rout-pki.sh revoke /run/rout-pki/admin /run/rout-pki/admin/certs/jona.crt
rout-pki.sh gencrl /run/rout-pki/admin
```
