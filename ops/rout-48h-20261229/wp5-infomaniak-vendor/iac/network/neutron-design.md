# ROUT / Delplanche — Neutron / security-group design

## Topology

Eight projects, eight isolated network domains. There is no shared
network, no shared router and no cross-project security-group membership
that grants data-plane access by itself: inter-project flows are explicit
mTLS upstreams through the edge (public → edge → core/admin/mail/post),
core → connectors, core/mail → worm-vault, post → mail relay. Each hop is
declared in `security-groups.yaml` and mirrored in on-host nftables, so a
rule must exist in both layers to pass traffic.

| Project | Network | Router/floating IP | Public ingress |
|---|---|---|---|
| rout-staging (existing) | untouched | untouched | untouched |
| rout-prod-edge | 10.10.0.0/24 + fd10:10::/64 | yes | 80/443 tcp, 443 udp |
| rout-prod-core | 10.20.0.0/24 + fd10:20::/64 | no | none (8443 from edge) |
| rout-prod-admin | 10.30.0.0/24 + fd10:30::/64 | no | none (8443 from edge) |
| rout-prod-mail | 10.40.0.0/24 + fd10:40::/64 | yes | 25/465/587/993 |
| rout-prod-post | 10.50.0.0/24 + fd10:50::/64 | no | none (8443 from edge) |
| rout-prod-connectors | 10.60.0.0/24 + fd10:60::/64 | no | none (8443 from core) |
| rout-worm-vault | 10.70.0.0/24 + fd10:70::/64 | no | none (9000 writers) |

Private projects have no router and therefore no default route to the
internet: egress exists only via the declared upstream/proxy paths.
IPv6 is dual-stack everywhere and fail-closed — a v6 path that is not
explicitly declared does not exist, and v4 rules never implicitly cover v6.

## Invariants

- Port security ON everywhere (Neutron anti-spoofing); never disabled to
  "make routing work".
- Default SG rules deleted; ingress and egress both default-deny.
- Zero SSH: port 22 appears in no SG, no nftables file, no cloud-init.
  Administration is console + GitOps pull agent only.
- Metadata endpoints (169.254.169.254, 169.254.170.2, fd00:ec2::254) are
  denied at SG, nftables and application SSRF policy — three layers.
- DNS only to the designated resolver; no public-resolver fallback.
- Anti-spoofing + SG statefulness are Neutron's job; rate limiting,
  invalid-state drop and egress port policy are nftables' job. Neither
  layer alone is trusted.
