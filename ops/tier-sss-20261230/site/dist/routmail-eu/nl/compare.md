---
title: "Vergelijk — ROUT // MAIL"
description: "ROUT // MAIL-ontwerpdoelen versus conventionele webmail, E2EE-mailbox en zelf-gehoste archetypen. Geen ongeverifieerde claims over genoemde bedrijven."
canonical: https://routmail.eu/nl/compare.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# Vergelijk — archetypen, geen aanvalsadvertenties

Een vergelijkingsmatrix is alleen eerlijk als elke cel controleerbaar is. Deze vergelijkt ontwerparchetypen, geen genoemde concurrenten, en de ROUT // MAIL-kolom is gelabeld als ontwerpdoel tot launch-verificatie. Waar ROUT vandaag verliest — pre-launch — zegt de matrix dat.

## Matrix

| Criterium | ROUT // MAIL (ontwerpdoel) | Conventionele webmail | E2EE-mailbox | Zelf gehost |
|---|---|---|---|---|
| Maillichamen bewaard op providerschijf | ○ 0 per ontwerp | ● ja | ◐ versleuteld in rust | ◐ je eigen server |
| Handle/adres ooit heruitgegeven aan iemand anders | ○ voor altijd getombstoned | ● gerecycleerd na inactiviteit (typisch) | ● gerecycleerd (typisch) | ◐ jouw keuze |
| Wachtwoord-phishingoppervlak | ○ alleen passkeys | ● wachtwoord (+2FA) | ◐ wachtwoord (+2FA) | ◐ varieert |
| Browser houdt ontsleutelingssleutels vast | ○ native-only lock | ● webmail houdt de sessie | ● webmail ontsleutelt in de browser | ◐ varieert |
| Verzenderbeleid vóór het berichtlichaam (DATA) | ● pinning + default-deny + DMARC | ○ aanvaarden, dan filteren | ○ aanvaarden, dan filteren | ◐ configureerbaar |
| Post-quantum hybride envelope (demo, verifieerbaar) | ● X25519+ML-KEM-768 in Inspector | ○ | ◐ varieert per provider | ○ |
| Lengteverhulling (PADME-vulling) | ● bewijzen + envelope-demo | ○ | ○ | ○ |
| Publieke statische site: cookies / trackers | ○ 0 / 0 | ● typisch aanwezig | ◐ typisch minimaal | ◐ jouw keuze |
| Live dienst waar je vandaag voor kunt registreren | ○ pre-launch, eerlijk | ● ja | ● ja | ● zelf hosten vandaag |
| Operationele last voor jou | ○ geen (beheerd, bij lancering) | ○ geen | ○ geen | ● de volledige stack is van jou |

## De matrix lezen

● = ja · ◐ = gedeeltelijk / varieert · ○ = nee. 'Typisch' beschrijft het archetype, geen specifieke provider.

Het structurele verschil is geen feature-telling. Een mailbox bewaart mail en verhuurt een adres; ROUT // MAIL bewaart geen maillichaam en bindt het adres aan een identiteitsrecord dat getombstoned wordt, nooit heruitgegeven.

Markdown-twin van https://routmail.eu/nl/compare.html · ROUT / Delplanche · pre-launch, niet gedeployed.
