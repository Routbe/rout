---
title: "Architectuur — ROUT // MAIL"
description: "Zero-Disk Rust SMTP, vier adres-tiers, rolverdeling over drie origins en het berichtpad. Pre-launch ontwerp, geen live dienst."
canonical: https://routmail.eu/nl/architecture.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# Architectuur — zero-disk per ontwerp

Hoe ROUT // MAIL ontworpen is. Dit is een pre-launch ontwerpdocument, geen live dienst: niets is gedeployed en geen adres kan vandaag geopend worden.

## Zero-Disk Rust SMTP

De SMTP-rand is een geheugenveilige Rust-daemon met één harde regel: platte tekst raakt nooit de schijf. Een inkomend bericht bestaat alleen in RAM terwijl het beleid draait, wordt eventueel in RAM versleuteld en daarna doorgestuurd naar je eigen inbox. Geen mailbox, geen maillichaam op schijf, geen spool die kan lekken, in beslag genomen of geback-upt kan worden; alleen een compact, lokaal versleuteld afleverbewijs (PADME-gevuld, zonder mailinhoud) mag optioneel bewaard blijven in het E2EE Delivery Ledger.

De afweging is eerlijk en bewust: RAM is eindig, dus berichtgrootte en snelheidsgrenzen falen gesloten met een tijdelijke SMTP-fout, en een crash vóór aanvaarding betekent dat de verzendende server het opnieuw probeert — standaard SMTP-semantiek — in plaats van stil verlies uit een half geschreven spoolbestand.

## De vier tiers

Eén handle, vier soorten adres, vier verschillende beloftes. De tier maakt deel uit van het adres zelf, zodat een correspondent ziet naar welk soort record hij schrijft.

| Tier | Voorbeeld | Belofte |
|---|---|---|
| 1 | alex.vermeer@routmail.eu | Geverifieerde handle, gebonden aan een ROUT-identiteitsrecord |
| 2 | kestrel4827@u.routmail.eu | Pseudoniem, per ontwerp onkoppelbaar aan Tier 1 |
| 3 | reverse-alias (HMAC-afgeleid) | Per correspondent, herroepbaar zonder de handle te wijzigen |
| 4 | getombstoned | Vrijgegeven en gepensioneerd; nooit opnieuw uitgegeven aan wie dan ook |

## Rolverdeling: drie origins, drie taken

Elke origin bewaart alleen wat haar taak vereist. Een compromittering van de publieke site levert geen sleutels op; een compromittering van de account-origin levert geen mail op.

| Origin | Taak | Bewaar |
|---|---|---|
| routmail.eu | Publieke archiefsite (deze site) | Statische pagina's, 0 cookies, geen sleutels, geen mail |
| app.routmail.eu | Account en instellingen, geïsoleerde origin | OIDC + PKCE + DPoP-sessie; geen mailsleutels |
| rout.be | Identiteit: passkeys en handle-register | Het handle-record waaraan elke tier bindt |

## Berichtpad

De SMTP-sessie opent; het verzenderbeleid draait vóór DATA (pinning, default-deny, DMARC). Ruwe bytes worden gecontroleerd op smuggling-vormen — kale LF, obs-fold, controlebytes — en geweigerd, niet hersteld. Aanvaarde mail bestaat alleen in RAM, wordt eventueel in RAM versleuteld en doorgestuurd naar je eigen inbox. Geen maillichaam bereikt de schijf. Alleen een optioneel PADME-gevuld, versleuteld afleverbewijs mag bewaard worden.

## Eerlijke status

Pre-launch. Deze site is lokaal gebouwd en geverifieerd en is niet gedeployed; adressen zijn niet open; artefact-ondertekening is pre-Fase-0 (niet ondertekend). De Inspector-pagina draait het beleidsmodel en een echte post-quantum envelope lokaal in je browser, zodat het ontwerp te controleren is en niet alleen te lezen.

Markdown-twin van https://routmail.eu/nl/architecture.html · ROUT / Delplanche · pre-launch, niet gedeployed.
