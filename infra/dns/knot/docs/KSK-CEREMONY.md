# Offline-KSK-ceremonie — runbook (rout.be + rout.dlp.li)

De KSK (alg 15, Ed25519) is de wortel van vertrouwen voor de zone.
Hij wordt offline geboren, leeft offline, en tekent alleen
vooraf-gegenereerde ZSK-sets. Dit runbook is de menselijke procedure;
CI (`scripts/ci_proof.py`) rehearsalt exact dezelfde `keymgr`-stappen
met efemere sleutels en gescheiden mounts, maar vervangt de echte
ceremonie nooit.

## Rollen en harde regels

- **KSK-operator** (Jona) + **getuige**: ceremonie nooit alleen,
  transcript (commando's + hashes, geen secrets) wordt bewaard.
- **Air-gap**: KSK-machine heeft geen netwerk tijdens de ceremonie;
  alleen KSR (in) en SKR + DS (uit) kruisen de brug op verse media.
- **Nooit in git**: KSK/ZSK-private-keys, TSIG-secrets, KASP-db.
  Alleen publieke DS/DNSKEY-fingerprints mogen in het transcript.
- **Per zone een eigen KSK** (rout.be ≠ rout.dlp.li), zodat één
  compromis nooit beide zones raakt.
- Backup: KASP-db + keystore versleuteld, Shamir-split (bv. 3-of-5)
  over fysiek gescheiden dragers; restore wordt jaarlijks gerehearsald
  op een wegwerpmachine vóór een echte rollover nodig is.

## Voorbereiding (ZSK-side, hidden primary)

```sh
# Config renderen (secrets uit secret-store, nooit uit git):
python3 infra/dns/knot/scripts/render.py --mode production \
  --out /etc/knot --set=... infra/dns/knot/config/knot-hidden-primary.conf

# ZSKs voor 180 dagen pregenereren en KSR exporteren:
keymgr -c /etc/knot/knot-hidden-primary.conf rout.be. pregenerate +180d
keymgr -c /etc/knot/knot-hidden-primary.conf rout.be. generate-ksr +0 +180d \
  > rout.be.ksr
sha256sum rout.be.ksr   # fingerprint out-of-band aan KSK-operator
```

## Ceremonie (KSK-side, air-gapped)

```sh
# Eenmalig: KSK genereren (alleen hier, alleen nu):
keymgr -c knot-ksk-offline.conf rout.be. generate \
  algorithm=ed25519 ksk=yes zsk=no publish=-1h active=-1h

# KSR-fingerprint verifiëren tegen out-of-band waarde, dan tekenen:
sha256sum rout.be.ksr
keymgr -c knot-ksk-offline.conf rout.be. sign-ksr rout.be.ksr > rout.be.skr

# DS voor de parent (registrar .be / dlp.li-zone), digest-type 2:
keymgr -c knot-ksk-offline.conf rout.be. ds
keymgr -c knot-ksk-offline.conf rout.be. dnskey   # fingerprint in transcript
```

Herhaal voor `rout.dlp.li.` met zijn eigen KSK en KSR/SKR.

## Terug op de ZSK-side

```sh
keymgr -c /etc/knot/knot-hidden-primary.conf rout.be. validate-skr rout.be.skr
keymgr -c /etc/knot/knot-hidden-primary.conf rout.be. import-skr rout.be.skr
knotc -c /etc/knot/knot-hidden-primary.conf zone-keys-load rout.be.
# Verifiëren vóór DS-publicatie:
dig @<secondary> rout.be DNSKEY +dnssec
delv @<secondary> -a <ksk-anchor> +root=rout.be rout.be A   # fully validated
```

Pas als `delv` vanaf een externe resolver met de nieuwe DS als anker
valideert, gaat de DS naar de parent. CDS/CDNSKEY (`always`) houdt
daarna de parent bij rollovers in sync, maar de eerste DS is altijd
handmatig + geverifieerd.

## Ritme en rollovers

- **ZSK**: 90d lifetime, pregenerate-venster 180d → ceremonie
  (KSR/SKR) minstens elke 120 dagen, alarm op SKR-dekking < 60d.
- **KSK-rollover**: nieuwe KSK offline genereren, dubbel tekenen
  (oude + nieuwe KSK in DNSKEY-set via nieuwe SKR), DS bij parent
  vervangen, oude DS pas weg na parent-TTL + RRSIG-venster, dan
  oude KSK retiren in een volgende ceremonie.
- **Emergency SKR**: bij elke ceremonie ook een backup-SKR maken met
  een pre-published backup-ZSK als actief (Knot-docs, "Emergency
  SKR"), verzegeld bewaren; bij ZSK-compromis: backup-SKR importeren,
  keys alignen, `zone-keys-load` — geen ceremonie nodig in crisis.
- **KSK-compromis**: nieuwe KSK + DS-noodwissel bij registrar is de
  enige route; daarom Shamir-backup en registrar-toegang (2FA)
  altijd getest paraat.

## Wat CI wel/niet bewijst

Wel: dezelfde `keymgr`-commando's, key-separatie via mounts,
tekenen/valideren/transfer end-to-end. Niet: air-gap-discipline,
media-handling, getuigen, Shamir, registrar-DS-publicatie. Die
blijven mensenwerk met dit runbook als checklist.
