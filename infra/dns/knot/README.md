# Pinnacle DNS — Knot hidden primary, offline KSK (DNS-as-code)

Doelbeeld voor `rout.be` + child-zone `rout.dlp.li`: eigen authoritative
DNS met soevereine sleutelcustody, in plaats van provider-DNSSEC.
**Niets hier is live.** Live DNS blijft Infomaniak (NS + alg-13 DNSSEC)
tot een apart cutover-akkoord; deze map is het voorbereide, in CI
bewezen doelbeeld. €0, geen live DNS-mutatie, geen merge-besluit.

## Architectuur

```
offline KSK-machine (air-gapped, geen knotd, luistert nergens)
  keymgr generate (KSK alg 15 Ed25519) · sign-ksr · ds
        │  alleen KSR in / SKR + DS uit (docs/KSK-CEREMONY.md)
        ▼
hidden primary (ZSK-side, NIET in NS-set)
  Knot, manual + offline-ksk, NSEC3 RFC 9276 (0 iter, leeg zout)
  tekent met ZSKs; DNSKEY-RRset vooraf getekend door offline KSK
        │  AXFR/IXFR + NOTIFY over XoT (TLS), TSIG hmac-sha256
        │  + cert-pin aan beide kanten, ACL = adres+TSIG+pin+protocol
        ▼
publieke secondaries ns1/ns2.rout.be (Knot, tekenen zelf niets)
        │
        ▼  DS (alg 15, digest 2) bij registrar/parent (.be / dlp.li)
```

- **Zones als code**: `zones/rout.be.zone`, `zones/rout.dlp.li.zone`
  (child-zone; delegatie-snippet `zones/delegation.dlp.li.txt`).
  Documentatie-IP's + nul-TLSA zijn bewuste placeholders:
  `scripts/render.py --mode production` weigert ze (fail-closed),
  CI bewijst die weigering als negatieve test.
- **Configs als templates**: `config/knot-hidden-primary.conf`,
  `config/knot-secondary.conf`, `config/knot-ksk-offline.conf`.
  Tokens (`__TSIG_SECRET_…__`, pins, adressen) komen bij render uit de
  secret-store; er staat geen enkel secret of private key in git
  (statisch afgedwongen).
- **Beleid**: alg 15 Ed25519 KSK+ZSK gescheiden (`single-type-signing:
  off`), `manual: on`, `offline-ksk: on`, keytag-modulo 0/2 (ZSK) vs
  1/2 (KSK), ZSK-lifetime 90d met pregenerate-venster, RRSIG-lifetime
  21d / refresh 7d, CDS/CDNSKEY `always` digest SHA-256, CAA
  (alleen Let's Encrypt + iodef), TLSA 3 1 1, DMARC reject, null-MX
  op de admin-zone.

## Bewijs (CI, echte containers — geen mocks)

`.github/workflows/dns-knot.yml` draait `scripts/ci_proof.py` tegen
digest-gepinde `cznic/knot:v3.6.3` met efemere sleutels/certs:

1. `kzonecheck` op beide zones.
2. Volledige offline-KSK-ceremonie per zone met gescheiden mounts:
   KSK alleen op de KSK-side, ZSK-pregenerate op de primary,
   KSR → `sign-ksr` → `validate-skr` → `import-skr`, DS alg15/2.
   Keystore-bestanden van beide kanten zijn disjunct (gecontroleerd).
3. Primary tekent; secondary synct via XoT-AXFR (TSIG + cert-pin).
4. Op de secondary: KSK 257 + ZSK 256 (alg 15), `NSEC3PARAM 1 0 0 -`,
   CDS/CDNSKEY/CAA/TLSA met RRSIG.
5. `ldns-verify-zone` over de volledige getekende zone, plus
   tamper-negatief (1 gemuteerd cijfer moet falen).
6. RRSIG-venster: inception ≤ nu, expiry ≥ nu+7d, allemaal alg 15.
7. `delv` met alleen de KSK als trust anchor: A-record én
   NXDOMAIN/NSEC3-denial `fully validated`.
8. AXFR zonder TSIG wordt geweigerd; handmatige XoT-AXFR mét TSIG
   levert de getekende zone.
9. Serial-bump + nieuw record → NOTIFY/transfer → secondary serveert
   het nieuwe record getekend (IXFR-pad; transfer-log in evidence).

Elke stap is fail-closed: mislukking = rode CI, geen GAP-echo.

## GAPs — expliciet, geen theater

- **Geen live secondaries**: ns1/ns2 bestaan nog niet als echte
  EU-nodes (anycast/SLA, RPKI, monitoring). Eén hidden primary +
  twee toekomstige secondaries is pas productie als die nodes er
  echt staan; tot dan blijft Infomaniak/deSEC-route de veilige fase 1
  (zie DNS-audit 2026-12-16).
- **Geen echte KSK-ceremonie uitgevoerd**: runbook + CI-rehearsal met
  efemere sleutels bestaan; de echte ceremonie (air-gap, getuigen,
  Shamir-backup, DS-publicatie bij registrar) is mensenwerk met
  apart akkoord — zie `docs/KSK-CEREMONY.md`.
- **Placeholders**: echte edge/MX-IP's, TLSA-hashes (via
  `infra/scripts/dane_rollover.py`), CAA `accounturi` +
  `validationmethods`, DKIM-selectors en glue bij de registrar
  ontbreken bewust; productie-render weigert tot ze ingevuld zijn.
- **Parent-kant**: DS-publicatie in `.be` (registrar) en in `dlp.li`
  is niet geautomatiseerd en niet getest tegen de echte parents;
  CDS/CDNSKEY wordt wel gepubliceerd en in CI geverifieerd.
- **XoT-certcustody productie**: CI gebruikt efemere self-signed
  certs + pins; productie-certs (eigen CA, rotatie, pin-rollover)
  zijn staging-werk.
- **Soak/chaos**: geen 24–48u soak, geen secondary-uitval- of
  RRSIG-expiry-alarmproof; dat hoort bij de staging-acceptatie.

## Cutover-volgorde (later, apart akkoord per stap)

1. Echte secondaries + hidden primary op staging, 24–48u soak,
   `delv` vanaf externe resolvers tegen staging-DS.
2. Echte KSK-ceremonie, DS klaarzetten bij registrar.
3. TTL's verlagen, zone byte-identiek aan live snapshot plus
   bewuste delta's (wildcard weg, expliciete records).
4. NS + DS in één registrar-actie; oude zone 14 dagen bevroren als
   rollback. `rout.dlp.li` apart en later (eerst CNAME→A/AAAA,
   delegatie pas daarna).
