---
title: "Beveiliging — ROUT // MAIL"
description: "Fail-closed SMTP-beleid, Native-Only Lock, eerlijk dreigingsmodel en RFC-matrix. Ontwerpverbintenissen, geen claims over een draaiende dienst."
canonical: https://routmail.eu/nl/security.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# Beveiliging — fail closed, of helemaal niet

Het beveiligingsmodel zoals ontworpen, inclusief wat het niet beschermt. Pre-launch: ontwerpverbintenissen die vóór het eerste adres geverifieerd moeten worden, geen claims over een draaiende dienst.

## ROUT-POLICY-V2

Eén geversioneerd beleid beslist over elke SMTP-sessie, in een vaste fail-closed volgorde. Kan een controle niet draaien, dan is het antwoord nee — nooit een stille goedkeuring.

Client-ondertekend beleid: elke beleidswijziging wordt lokaal ondertekend met een hybride Ed25519- EN ML-DSA-65-handtekening (passkey-envelope, monotone epoch, Native-Only Policy Lock) — een gecompromitteerde webserver of database kan niet stilzwijgend een BCC toevoegen, een sleutel wisselen of beleid terugrollen.

Eerst de smuggling-vorm: kale LF, kale CR, obs-fold of controlebytes → 550 5.5.2, vóór elke vertrouwenscontrole. Daarna sleutelpinning: een verzendersleutel die niet overeenkomt met de gepinde sleutel → 550, ook als DMARC slaagt. Ten derde default-deny: een verzender die niet op de allowlist staat → 550 vóór DATA. DMARC afgedwongen, niet alleen geobserveerd: alignment-falen onder p=reject → 550. Nooit platte tekst op schijf; handles voor altijd getombstoned, nooit gerecycleerd.

## Native-Only Lock

Beleids- en ontsleutelingssleutels bestaan alleen in native apps, in platform-eigen beveiligde opslag. De browser houdt nooit een beleids- of mailsleutel vast: app.routmail.eu is voor account en instellingen op een geïsoleerde origin, en er is geen webmail-sleuteldepot om te phishen, te lekken of gedwongen af te geven.

De prijs is gemak, eerlijk benoemd: mail lezen vereist een native client, en alle toestellen verliezen betekent herstel via het ROUT-passkeyrecord — geen wachtwoord-resetlink in andermans inbox. De browserdemo in de Inspector gebruikt daarom alleen efemere demosleutels, gegenereerd en vernietigd in de pagina; het is een bewijs van de envelope, geen mailclient.

## Eerlijk dreigingsmodel

Een model dat alles claimt, beschermt niets. Dit is de grens zoals ontworpen.

| Beschermt tegen | Beschermt niet tegen |
|---|---|
| Mail in rust: de server bewaart geen maillichaam; hoogstens een PADME-gevuld, versleuteld afleverbewijs | Een gecompromitteerd eindpunt: malware op het toestel ziet platte tekst |
| Handle-recycling en impersonatie via heruitgifte | De kopie van de correspondent: zijn server, zijn regels |
| SMTP-smuggling en parser-differentiëlen (kale LF) | Metadata: timing en correspondenten zijn zichtbaar voor het netwerk; PADME vervaagt alleen de grootte |
| Gephishte wachtwoorden: passkeys, geen gedeelde cookies | Dwang en wettelijke verplichting gericht op de persoon, niet op de server |

## RFC-matrix

De status is eerlijk: elke rij is een ontwerpdoel of een lokaal gemodelleerde controle tot launch-verificatie. Niets hieronder wordt als live geclaimd.

| RFC | Domein | Status |
|---|---|---|
| 5321 | SMTP | Ontwerpdoel |
| 5322 | Berichtformaat, regels van 998 octetten | Gemodelleerd in Inspector |
| 7208 | SPF | Ontwerpdoel |
| 6376 | DKIM | Ontwerpdoel |
| 7489 | DMARC p=reject | Gemodelleerd in Inspector |
| 8461 | MTA-STS | Ontwerpdoel |
| 8460 | TLS-RPT | Ontwerpdoel |
| 7672 | DANE voor SMTP | Ontwerpdoel |
| 8617 | ARC | Ontwerpdoel |
| 6531 | SMTPUTF8 | Ontwerpdoel |
| 8689 | REQUIRETLS | Ontwerpdoel |
| 8058 | One-click uitschrijven | Ontwerpdoel |

## Status en contact

Pre-launch, niet gedeployed, artefact-ondertekening pre-Fase-0 (niet ondertekend) — zie security-status.json. Beveiligingscontact: hallo@rout.be, ook in /.well-known/security.txt. De clearsign-procedure voor dat bestand is voorbereid en gedocumenteerd; de handtekening zelf is een ceremonie-stap van de eigenaar, nooit gefabriceerd.

Markdown-twin van https://routmail.eu/nl/security.html · ROUT / Delplanche · pre-launch, niet gedeployed.
