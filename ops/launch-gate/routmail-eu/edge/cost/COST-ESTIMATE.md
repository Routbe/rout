# ROUT / Delplanche — edge cost estimate (ESTIMATE, not a quote)

**Exact pricing: BLOCKED.** Source unknown in this block: no live
Infomaniak price list was consulted and no quote was taken, so no
figure below may be used for a spending decision. Numbers are a
planning envelope only, to size the launch gate conversation.

## Cost drivers (rout-prod-edge)

| Item | Count | Unit price | Monthly |
|---|---|---|---|
| Edge VM (2 vCPU / 4 GiB / 20 GiB, <=8 GiB ceiling) | 1 (launch) or 2 (HA) | UNKNOWN | UNKNOWN |
| Floating IPv4 | = node count | UNKNOWN | UNKNOWN |
| IPv6 | dual-stack | usually included, UNVERIFIED | UNKNOWN |
| Block/root disk | = node count | UNKNOWN | UNKNOWN |
| Egress | static site, small | quota/overage UNVERIFIED for this project | UNKNOWN |
| Object storage (bundles/state) | minimal | UNKNOWN | UNKNOWN |
| ACME certificates | Let's Encrypt + Google Trust | 0 | 0 |

## Planning envelope (ESTIMATE, unverified)

- 1 node: order of **EUR 10–35 / month** all-in for a small EU cloud VM
  + floating IP at typical European provider pricing.
- 2 nodes (HA, anti-affinity): roughly double, **EUR 20–70 / month**.
- These ranges are generic market intuition, NOT Infomaniak pricing.
  The existing project credit/quota situation must be checked at the
  launch gate before any spend; no resource creation without owner GO.

## To unblock exact pricing

Owner gate: read the Infomaniak Public Cloud price list / project
billing for the exact flavor matching 2 vCPU / 4096 MiB / 20 GiB in the
chosen region, floating-IP price, and egress terms; record source +
date here and replace UNKNOWN cells.
