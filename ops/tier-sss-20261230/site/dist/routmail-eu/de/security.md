---
title: "Sicherheit — ROUT // MAIL"
description: "Fail-closed SMTP-Policy, Native-Only Lock, ehrliches Bedrohungsmodell und RFC-Matrix. Design-Zusagen, keine Claims über einen laufenden Dienst."
canonical: https://routmail.eu/de/security.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# Sicherheit — fail closed, oder gar nicht

Das Sicherheitsmodell wie entworfen, einschließlich dessen, was es nicht schützt. Pre-Launch: Design-Zusagen, die vor der ersten Adresse zu verifizieren sind, keine Claims über einen laufenden Dienst.

## ROUT-POLICY-V2

Eine versionierte Policy entscheidet über jede SMTP-Sitzung, in fester fail-closed Reihenfolge. Kann eine Prüfung nicht laufen, lautet die Antwort nein — nie ein stilles Durchwinken.

Client-signierte Policy: Jede Policy-Änderung wird lokal mit einer hybriden Ed25519- UND ML-DSA-65-Signatur signiert (Passkey-Envelope, monotone Epoche, Native-Only Policy Lock) — ein kompromittierter Webserver oder eine kompromittierte Datenbank kann nicht still ein BCC hinzufügen, einen Schlüssel austauschen oder die Policy zurückrollen.

Zuerst die Smuggling-Form: nacktes LF, nacktes CR, Obs-Fold oder Steuerbytes → 550 5.5.2, vor jeder Vertrauensprüfung. Danach Schlüssel-Pinning: ein Absenderschlüssel, der nicht zum gepinnten Schlüssel passt → 550, auch wenn DMARC besteht. Drittens Default-Deny: ein Absender ohne Allowlist-Eintrag → 550 vor DATA. DMARC durchgesetzt, nicht nur beobachtet: Alignment-Fehler unter p=reject → 550. Nie Klartext auf Platte; Handles für immer tombstoned, nie recycelt.

## Native-Only Lock

Policy- und Entschlüsselungsschlüssel existieren nur in nativen Apps, im plattformeigenen sicheren Speicher. Der Browser hält nie einen Policy- oder Mail-Schlüssel: app.routmail.eu ist für Konto und Einstellungen auf einer isolierten Origin, und es gibt kein Webmail-Schlüsseldepot zum Phishen, Leaken oder erzwungenen Herausgeben.

Der Preis ist Bequemlichkeit, ehrlich benannt: Mail lesen erfordert einen nativen Client, und alle Geräte zu verlieren bedeutet Wiederherstellung über den ROUT-Passkey-Datensatz — keinen Passwort-Reset-Link im Postfach eines anderen. Die Browser-Demo im Inspektor nutzt deshalb nur ephemere Demo-Schlüssel, in der Seite erzeugt und vernichtet; sie ist ein Beweis der Envelope, kein Mail-Client.

## Ehrliches Bedrohungsmodell

Ein Modell, das alles behauptet, schützt nichts. Dies ist die Grenze wie entworfen.

| Schützt gegen | Schützt nicht gegen |
|---|---|
| Mail im Ruhezustand: Der Server hält keinen Mailkörper; höchstens einen PADME-gepolsterten, verschlüsselten Zustellnachweis | Einen kompromittierten Endpunkt: Malware auf dem Gerät sieht Klartext |
| Handle-Recycling und Identitätsdiebstahl durch Neuvergabe | Die Kopie des Korrespondenten: sein Server, seine Regeln |
| SMTP-Smuggling und Parser-Differenziale (nacktes LF) | Metadaten: Zeiten und Korrespondenten sind für das Netz sichtbar; PADME verwischt nur die Größe |
| Gephishte Passwörter: Passkeys, keine geteilten Cookies | Zwang und gesetzliche Verpflichtung gegen die Person, nicht gegen den Server |

## RFC-Matrix

Der Status ist ehrlich: Jede Zeile ist ein Designziel oder eine lokal modellierte Prüfung bis zur Launch-Verifizierung. Nichts unten wird als live behauptet.

| RFC | Bereich | Status |
|---|---|---|
| 5321 | SMTP | Designziel |
| 5322 | Nachrichtenformat, 998-Oktett-Zeilen | Im Inspektor modelliert |
| 7208 | SPF | Designziel |
| 6376 | DKIM | Designziel |
| 7489 | DMARC p=reject | Im Inspektor modelliert |
| 8461 | MTA-STS | Designziel |
| 8460 | TLS-RPT | Designziel |
| 7672 | DANE für SMTP | Designziel |
| 8617 | ARC | Designziel |
| 6531 | SMTPUTF8 | Designziel |
| 8689 | REQUIRETLS | Designziel |
| 8058 | One-Click-Abmeldung | Designziel |

## Status und Kontakt

Pre-Launch, nicht deployed, Artefakt-Signatur pre-Fase-0 (unsigniert) — siehe security-status.json. Sicherheitskontakt: hallo@rout.be, auch in /.well-known/security.txt. Das Clearsign-Verfahren für diese Datei ist vorbereitet und dokumentiert; die Signatur selbst ist ein Zeremonie-Schritt des Eigentümers, nie fabriziert.

Markdown-Zwilling von https://routmail.eu/de/security.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
