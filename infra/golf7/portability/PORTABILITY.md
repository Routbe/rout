# Provider-portabiliteit — Scaleway / Hetzner CX33-check (Golf 7)

Vorm: `single_sovereign`-klasse, 4 vCPU / 8 GB, excl. btw/maand.
Machine-leesbaar + rekenkundig gecontroleerd in `providers.json` /
`check.py` (CI). Prijzen gecheckt 2026-12-16.

| Provider | Vorm | €/maand excl. | Bestelbaar? | Nota |
|---|---|---:|---|---|
| Infomaniak dc4-a (CH) | a4-ram8-disk20 + IPv4 | 18,32 | pending Level 2/dc4 | Zwitsers recht, OpenStack; huidige keuze |
| Hetzner CX33 (DE/FI) | shared 4/8/80 incl. IPv4 | 8,99 | **NEE** | CX-lijn "currently unavailable" voor nieuwe orders |
| Hetzner CPX32 (Helsinki) | 4/8/160 incl. IPv4 | 30,49 | ja | bestelbare 8 GB-uitgang; Nürnberg €35,99 |
| Scaleway DEV1-L (FR/NL/PL) | shared 4/8 | 31,27 + storage/IPv4 | ja | €0,0428/u; geen SLA op DEV1 |
| Scaleway PRO2-XXS | dedicated 2/8 | 40,95 + storage/IPv4 | ja | €0,0561/u; maar 2 vCPU |

## De CX33-val (waarom deze check bestaat)

CX33 aan €8,99 is de prijs die in elke vergelijking opduikt, maar de
cost-optimized CX/CAX-lijn staat sinds eind juni 2026 op "currently
unavailable" voor nieuwe klanten (Hetzner-pagina, opnieuw gelezen
2026-12-14/15). Wie CX33 in een begroting zet, begroot een server die
niet te bestellen is. De eerlijke Hetzner-uitgang is CPX32:
€30,49 (Helsinki, na de 15%-verlaging van 10 nov 2026) tot €35,99
(Nürnberg) — ongeveer 1,7× de Infomaniak-vorm, niet goedkoper.
`check.py` faalt als CX33 ooit als bestelbaar wordt gemarkeerd zonder
dat dit document mee verandert.

## Conclusie

1. Infomaniak blijft goedkoopst én Zwitsers; geen reden om te bewegen.
2. Nooduitgang 1: Hetzner CPX32 (EU, €30,49–35,99).
3. Nooduitgang 2: Scaleway DEV1-L (€31,27 + storage/IPv4, shared,
   geen SLA) of PRO2-XXS als dedicated vCPU zwaarder weegt dan prijs.
4. Portabiliteit zit in de OpenTofu-modules + standaard OpenStack-API.
   Provider-specifiek blijven alleen: flavor-namen, FIP-gedrag,
   Object-Storage-CIDR's, PTR/poort-25 — precies de dc4-a-variabelen
   in `../dc4/`. Geen nieuwe lock-in buiten die variabelen introduceren.
5. Alle permanente vormen blijven ≤8 GB RAM/node (2027-prijsguard,
   Infomaniak FAQ 2944); `check.py` bewaakt dat in deze tabel.

GAP: list prices, geen offertes; beschikbaarheid kan per dag wijzigen
(CX-lijn heropening = opnieuw checken, niet aannemen).
