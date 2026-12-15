# HA edge (Caddy)

One identical Caddy per edge node behind the own-edge floating
IPv4+IPv6 pair (definitive; no Octavia amphorae on the public path).
Caddy is the chosen edge: it is already the edge in the self-host
stack and terminates the admin mTLS gate natively. `envoy.yaml` keeps
the same post-quantum + mTLS profile in Envoy form (>= 1.40,
BoringSSL) so the profile is proven portable, not as a second
production proxy.

Post-quantum profile (docs/security/PQ-HYBRID.md): X25519MLKEM768
pinned first on every vhost and on the internal service-mTLS legs
(edge presents the service-CA `rout_edge` client certificate, upstream
certificates verified against the service CA). Internal mTLS is the
target state: app/admin listeners must terminate TLS with service-CA
certificates before this config is applied.

One identical Caddy per edge node behind the own-edge floating-IP
pair (OpenTofu edge module). Octavia is explicitly not used
(decision recorded in docs/EXIT-CUTOVER-RUNBOOK.md).
Envoy was considered and not chosen: Caddy is already the edge in the
self-host stack, terminates the admin mTLS gate natively, and a second
proxy technology would be operational surface without a security gain.

## Admin gate contract

1. TLS handshake on `rout.dlp.li` requires a client certificate
   chaining to the dedicated admin client CA (`require_and_verify`).
   No certificate, revoked/expired certificate or a certificate from
   the service CA fails the handshake; the sign-in page is never
   reached.
2. The certificate subject must match the allowlisted admin identity
   (`ADMIN_CLIENT_CN`); valid-but-not-allowlisted fails closed with
   403 and is logged.
3. Passkey sign-in remains mandatory inside the gate, gate identity
   and passkey identity must be the same person (the app binds
   `X-Admin-Client-Subject`, which only this vhost sets and the
   public/customer vhosts strip), sensitive actions keep step-up
   passkey re-authentication.
4. Upstream is the dedicated admin pair (`rout-admin-1/2` on app-net),
   never the public app container and never a public LB pool member.
5. Header/TLS parity: admin imports the same security-headers and
   curves as public, plus enforced COEP and noindex on every
   response. The compliance gate proves admin is equal-or-stronger
   over IPv4 and IPv6 separately.
6. Gate-off (including debugging) needs explicit operator akkoord
   with an expiry; there is no fallback login path.

## Activation gates (staging proof, not assumed)

- CA-staging issuance for the public profile (P-384/6-day/ARI) and
  shared certificate storage across both edge nodes before the
  short-lived profile is enabled; customer on-demand issuance stays a
  separate path/account.
- Negative tests: no cert, service-CA cert, expired cert,
  non-allowlisted admin cert, valid gate + wrong passkey, valid
  passkey without gate; admin routes 404 on public hostnames, public
  routes absent on the admin hostname, admin port unreachable from
  the public container and from the internet.
- A+AAAA parity per family (same SANs/HSTS/health) via
  `infra/scripts/verify-dns-cutover.py` before any AAAA is published.

## Blue/green canary (Envoy variant)

`envoy.yaml` carries `app_blue`/`app_green` and
`rout_admin_blue`/`rout_admin_green` clusters (HA pair each, health
checks, outlier ejection, circuit breakers) behind separate
public/admin listeners. Weights come from filesystem RDS
(`/run/rout-envoy/rds.json`) rendered by
`infra/release/release_engine.py`: steps 0/1/5/25/50/100% green,
promotion only on rout-verify pass + compliance 0 failures + health
+ error/latency budget, and any failed gate auto-rolls back to 0%
green via the same atomic rename (subsecond decide+render+rename,
proven in CI; Envoy reload latency is a staging measurement).
Access logs are zero-IP (no downstream address or forwarding
headers), the admin interface is a unix socket, and no public route
can name an admin cluster. Caddy remains the chosen production
edge; see `infra/release/README.md` for the full pipeline and what
still waits on Infomaniak staging.
