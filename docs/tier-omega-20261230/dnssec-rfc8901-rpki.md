# Multi-signer DNSSEC (RFC 8901) blueprint + RPKI sentinel

ROUT / Delplanche. **Blueprint only: 0 live DNS changes.** Every step
below needs its own owner GO; key generation/custody is owner territory.

## Target model (RFC 8901 §4, model 2)

Two independent providers (e.g. current authoritative + a second EU
provider; provider choice is an open owner decision). Each provider:

- generates and holds **its own** KSK+ZSK; private keys never leave
  the provider and are never shared with the other provider;
- publishes the **union** of both providers' DNSKEYs at the apex;
- signs the full zone, including the other provider's DNSKEY RRset.

Parent DS set contains one DS per KSK. Child CDS/CDNSKEY (RFC 8078)
signal DS changes; parent automation must be verified to honour them
before relying on it (registrar support is UNVERIFIED until tested on
a throwaway zone). Algorithms: 13 (ECDSA P-256) and/or 15 (Ed25519)
only; RSA/DSA rejected for new keys. NSEC vs NSEC3: open decision
(zone-walking exposure vs operational cost) — not decided here.

Failure property: losing either provider entirely must leave the zone
validating (remaining provider's keys are anchored by its DS and sign
the union). Losing both DS anchors or publishing a DS without a
matching DNSKEY makes the zone bogus — the sentinel treats both as
FAIL, never HOLD.

## Rollover sequence (each step gated by sentinel PASS + TTL wait)

1. Provider B provisions zone, imports zone data, generates keys.
2. Union DNSKEY published by both; each signs the union RRset.
   Sentinel must PASS on union-signing before any DS change.
3. CDS/CDNSKEY published for B's KSK; wait ≥ max(DS TTL, DNSKEY TTL).
4. Parent DS for B added (A's DS untouched). Wait ≥ DS TTL.
5. Verify from ≥2 external vantage points (validating resolvers,
   DoH/DoT) that both providers' answers validate.
6. Only then may A-side changes (provider exit, algorithm rollover)
   start, in reverse order, one provider at a time.

RRSIG headroom gate: no step starts with < 7 days to earliest apex
RRSIG expiry (sentinel HOLD). Expired RRSIG = FAIL/page.

## RPKI sentinel

For every announced prefix (edge/core critical, others non-critical):
ROA coverage checked against the host's RPKI validator. Invalid =
FAIL (hijack or mis-origination; page, do not "wait and see").
NotFound on a critical prefix = HOLD (publish ROA first). No
observations = HOLD; absence is never PASS. ASPA (provider
authorisation) is noted as future work once validator support is
verified; it is not claimed here.

## Implementation in this Draft

`crates/rout-omega/src/dnssec.rs`: pure `evaluate_dnssec` /
`evaluate_rpki` / `combine` over observation structs, findings list
with FAIL:/HOLD:/OK: prefixes, worst-verdict-wins. No network I/O, no
DNS mutation, no key handling.

## BLOCKED / open

- Second provider selection + contract: owner decision.
- Registrar CDS automation support: UNVERIFIED (throwaway-zone test).
- KSK ceremony/custody for any self-held key: owner, air-gapped.
- Live DS/DNSKEY changes: separate GO per step, after freeze.
