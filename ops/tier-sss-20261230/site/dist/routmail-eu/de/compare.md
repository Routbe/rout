---
title: "Vergleich — ROUT // MAIL"
description: "ROUT // MAIL-Designziele gegenüber konventionellem Webmail, E2EE-Mailbox und Self-Hosted-Archetypen. Keine ungeprüften Claims über benannte Firmen."
canonical: https://routmail.eu/de/compare.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# Vergleich — Archetypen, keine Angriffswerbung

Eine Vergleichsmatrix ist nur ehrlich, wenn jede Zelle prüfbar ist. Diese vergleicht Design-Archetypen, keine benannten Wettbewerber, und die ROUT // MAIL-Spalte ist bis zur Launch-Verifizierung als Designziel gekennzeichnet. Wo ROUT heute verliert — Pre-Launch — sagt die Matrix es.

## Matrix

| Kriterium | ROUT // MAIL (Designziel) | Konventionelles Webmail | E2EE-Mailbox | Self-hosted |
|---|---|---|---|---|
| Mailkörper auf Provider-Platte gespeichert | ○ 0 per Design | ● ja | ◐ im Ruhezustand verschlüsselt | ◐ Ihr Server |
| Handle/Adresse je an jemand anderen neu vergeben | ○ für immer tombstoned | ● nach Inaktivität recycelt (typisch) | ● recycelt (typisch) | ◐ Ihre Wahl |
| Passwort-Phishing-Fläche | ○ nur Passkeys | ● Passwort (+2FA) | ◐ Passwort (+2FA) | ◐ variiert |
| Browser hält Entschlüsselungsschlüssel | ○ Native-Only Lock | ● Webmail hält die Sitzung | ● Webmail entschlüsselt im Browser | ◐ variiert |
| Absender-Policy vor dem Nachrichtenkörper (DATA) | ● Pinning + Default-Deny + DMARC | ○ annehmen, dann filtern | ○ annehmen, dann filtern | ◐ konfigurierbar |
| Post-Quantum-Hybrid-Envelope (Demo, verifizierbar) | ● X25519+ML-KEM-768 im Inspektor | ○ | ◐ variiert je Provider | ○ |
| Längenverhüllung (PADME-Polsterung) | ● Nachweise + Envelope-Demo | ○ | ○ | ○ |
| Öffentliche statische Site: Cookies / Tracker | ○ 0 / 0 | ● typischerweise vorhanden | ◐ typischerweise minimal | ◐ Ihre Wahl |
| Live-Dienst, für den Sie sich heute registrieren können | ○ Pre-Launch, ehrlich | ● ja | ● ja | ● heute selbst hosten |
| Operative Last für Sie | ○ keine (verwaltet, zum Start) | ○ keine | ○ keine | ● der volle Stack gehört Ihnen |

## Die Matrix lesen

● = ja · ◐ = teilweise / variiert · ○ = nein. „Typisch“ beschreibt den Archetyp, keinen bestimmten Anbieter.

Der strukturelle Unterschied ist keine Feature-Zählung. Eine Mailbox speichert Mail und vermietet eine Adresse; ROUT // MAIL speichert keinen Mailkörper und bindet die Adresse an einen tombstoned Datensatz, der nie neu vergeben wird.

Markdown-Zwilling von https://routmail.eu/de/compare.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
