---
title: "Architektur — ROUT // MAIL"
description: "Zero-Disk Rust-SMTP, vier Adress-Tiers, Rollentrennung über drei Origins und der Nachrichtenpfad. Pre-Launch-Design, kein Live-Dienst."
canonical: https://routmail.eu/de/architecture.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# Architektur — Zero-Disk per Design

Wie ROUT // MAIL entworfen ist. Dies ist ein Pre-Launch-Designdokument, kein Live-Dienst: Nichts ist deployed und keine Adresse kann heute eröffnet werden.

## Zero-Disk Rust-SMTP

Die SMTP-Kante ist ein speichersicherer Rust-Daemon mit einer harten Regel: Klartext berührt nie die Platte. Eine eingehende Nachricht existiert nur im RAM, während die Policy läuft, wird gegebenenfalls im RAM verschlüsselt und dann an Ihr eigenes Postfach weitergeleitet. Keine Mailbox, kein Mailkörper auf Platte, kein Spool, der lecken, beschlagnahmt oder gesichert werden könnte; nur ein kompakter, lokal verschlüsselter Zustellnachweis (PADME-gepolstert, ohne Mailinhalt) darf optional im E2EE Delivery Ledger bleiben.

Der Kompromiss ist ehrlich und bewusst: RAM ist endlich, also schlagen Nachrichtengröße und Ratenlimits mit einem temporären SMTP-Fehler geschlossen fehl, und ein Absturz vor der Annahme bedeutet, dass der sendende Server es erneut versucht — Standard-SMTP-Semantik — statt eines stillen Verlusts aus einer halb geschriebenen Spool-Datei.

## Die vier Tiers

Ein Handle, vier Arten von Adresse, vier verschiedene Versprechen. Der Tier ist Teil der Adresse selbst, damit ein Korrespondent sieht, an welche Art von Datensatz er schreibt.

| Tier | Beispiel | Versprechen |
|---|---|---|
| 1 | alex.vermeer@routmail.eu | Verifizierter Handle, gebunden an einen ROUT-Identitätsdatensatz |
| 2 | kestrel4827@u.routmail.eu | Pseudonym, per Design nicht mit Tier 1 verknüpfbar |
| 3 | Reverse-Alias (HMAC-abgeleitet) | Pro Korrespondent, widerrufbar ohne den Handle zu ändern |
| 4 | tombstoned | Freigegeben und stillgelegt; nie an irgendwen neu vergeben |

## Rollentrennung: drei Origins, drei Aufgaben

Jede Origin hält nur, was ihre Aufgabe erfordert. Eine Kompromittierung der öffentlichen Site liefert keine Schlüssel; eine Kompromittierung der Konto-Origin liefert keine Mail.

| Origin | Aufgabe | Hält |
|---|---|---|
| routmail.eu | Öffentliche Archiv-Site (diese Site) | Statische Seiten, 0 Cookies, keine Schlüssel, keine Mail |
| app.routmail.eu | Konto und Einstellungen, isolierte Origin | OIDC- + PKCE- + DPoP-Sitzung; keine Mail-Schlüssel |
| rout.be | Identität: Passkeys und Handle-Register | Der Handle-Datensatz, an den jeder Tier bindet |

## Nachrichtenpfad

Die SMTP-Sitzung öffnet; die Absender-Policy läuft vor DATA (Pinning, Default-Deny, DMARC). Rohe Bytes werden auf Smuggling-Formen geprüft — nacktes LF, Obs-Fold, Steuerbytes — und abgelehnt, nicht repariert. Angenommene Mail existiert nur im RAM, wird gegebenenfalls im RAM verschlüsselt und an Ihr eigenes Postfach weitergeleitet. Kein Mailkörper erreicht die Platte. Nur ein optionaler PADME-gepolsterter, verschlüsselter Zustellnachweis darf gespeichert werden.

## Ehrlicher Status

Pre-Launch. Diese Site ist lokal gebaut und verifiziert und ist nicht deployed; Adressen sind nicht offen; die Artefakt-Signatur ist pre-Fase-0 (unsigniert). Die Inspektor-Seite führt das Policy-Modell und eine echte Post-Quantum-Envelope lokal in Ihrem Browser aus, damit das Design geprüft werden kann, nicht nur gelesen.

Markdown-Zwilling von https://routmail.eu/de/architecture.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
