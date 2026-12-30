#!/usr/bin/env python3
"""Reproducible build: routmail.eu static dist. ROUT / Delplanche.
0 external requests, 0 cookies, JS only on Inspector (progressive enhancement).
32 pages: EN root x-default, /nl/ /fr/ /de/ x home/architecture/security/
legal/privacy/inspector/404/50x. Double-builds and asserts identical
MANIFEST.sha256. Fonts are pinned self-hosted WOFF2 subsets in ../fonts/
(Noto Serif/Sans + DejaVu Sans Mono, subset once, hashes in provenance)."""
import hashlib, base64, json, os, pathlib, shutil, subprocess, sys, tarfile, io, gzip, html
ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "routmail-eu"
BASE_SRC = pathlib.Path.home() / "workspace/rout-deepening7-20261230/wp2-brand-sites/sites/routmail-eu/assets"
TOKENS_SRC = pathlib.Path.home() / "workspace/rout-48h-20261229/wp2-spec-web/spec/tokens/design-tokens.json"
EPOCH = 1767225600  # 2026-01-01, fixed for reproducibility (SOURCE_DATE_EPOCH-style)
LANGS = ["en", "nl", "fr", "de"]
PAGES = ["index", "architecture", "security", "legal", "privacy", "inspector", "404", "50x"]
SITEMAP_PAGES = ["index", "architecture", "security", "legal", "privacy", "inspector"]
ALIAS_HMAC = "a99a9654b9e5fd90e515d6c8d4dcd5db48ec6622de403a1516cc74a2f5287985"
LEDGER_PLAINTEXT = "Subject: hello\n\nMeet at the archive at nine. Bring the signed handle card."
def prefix(lang): return "" if lang == "en" else lang + "/"
def url(lang, page=""):
    return "https://routmail.eu/" + prefix(lang) + (page + ".html" if page and page != "index" else "")
def esc(s): return html.escape(s, quote=True)

C = {
"en": dict(home="Home",arch="Architecture",sec="Security",legal="Legal",privacy="Privacy",inspector="Inspector",dark="Dark",
 title="Mail with a handle that stays yours — ROUT // MAIL",
 desc="ROUT // MAIL is a Zero-Disk Rust SMTP privacy router bound to your ROUT handle — not a mailbox: 0 mail bodies on disk. The address is an identity record, not a rental.",
 h1a="Mail with a handle that ",h1em="stays yours",h1b="",
 lead="ROUT // MAIL is a Zero-Disk Rust SMTP privacy router bound to your ROUT handle — not a mailbox: 0 mail bodies on disk. The address is an identity record, not a rental.",
 bullets=["A released handle is tombstoned forever and never given to someone else.",
  "Passkey sign-in through ROUT. No password to phish, no shared cookie with other products.",
  "Honest status: this static site is built and verified locally; it is not deployed yet, and addresses are not open for signup."],
 signup="Sign in or sign up at rout.be", status="Status: pre-launch. Artifact signing: pre-Fase-0 (unsigned). See security-status.json.",
 js="0 cookies · 0 external requests · JavaScript only on the Inspector page (progressive enhancement; every other page works with JavaScript off)",
 tier1="Tier 1 · verified handle",tier1n="Bound to a ROUT identity record. The stamp is the record, not a badge you can buy.",
 tier2="Tier 2 · pseudonymous",tier2n="Unlinkable by design. No name, no handle, no cross-reference to Tier 1.",
 tier34="Tier 3 is a revocable reverse-alias derived per correspondent. Tier 4 is tombstoned: released, retired, never reissued.",
 explore="Read the architecture",explore2="Read the security model",
 legal_h="Legal", legal_b=["Publisher: ROUT / Delplanche. Contact: hallo@rout.be.",
  "ROUT // MAIL is not yet offered as a service. Nothing on this site is an offer, a price, or a delivery date.",
  "Handles, once issued, are tombstoned on release and never recycled. The binding terms will be published here before the first address is issued — not after."],
 priv_h="Privacy", priv_b=["This static site sets 0 cookies, loads 0 external requests, and runs JavaScript only on the Inspector page, locally in your browser. Nothing you type into the Inspector leaves your device.",
  "The web server that will host this site may log requests for security and operations; the exact retention will be stated here before launch.",
  "Questions: hallo@rout.be."],
 insp_h="Inspector — SMTP policy, locally", insp_em="locally",
 insp_b="Five SMTP scenarios and an E2EE ledger, evaluated by a small Rust/WebAssembly kernel on this device — the policy state machine, CRLF check, PADME bucket and HMAC all run in WASM; JavaScript only renders the result. Without JavaScript/WebAssembly, every scenario below still reads in full; nothing is sent anywhere either way.",
 insp_label="Raw headers", insp_btn="Check locally", insp_padme="Message size (bytes) → PADME bucket",
 scen_h="Five scenarios", scen_note="Pick a scenario. With JavaScript on, the verdict is computed live by the WASM kernel; with it off, the same verdict is printed in each card.",
 ledger_h="E2EE ledger — what the server sees",
 ledger_b="Toggle between the server view and the device view. The server stores no mail body at all; only an optional compact, locally encrypted delivery receipt (PADME-padded, no mail content) can sit in the E2EE Delivery Ledger. Lengths below are computed by the WASM kernel (static values shown without JavaScript).",
 ledger_server="Server view",ledger_device="Device view",
 ledger_srv_note="Receipt ciphertext only. No subject, no body, no mail on disk.",
 ledger_dev_note="Plaintext, decrypted on the device with a key that never leaves it.",
 e404_h="Not found", e404_b="This address does not exist — and on ROUT // MAIL, an address that stops existing is never given to someone else.",
 e50x_h="Temporarily unavailable", e50x_b="The service is unavailable right now. Your handle and your mail are not affected by a web page being down."),
"nl": dict(home="Home",arch="Architectuur",sec="Beveiliging",legal="Juridisch",privacy="Privacy",inspector="Inspector",dark="Donker",
 title="Mail met een handle die van jou blijft — ROUT // MAIL",
 desc="ROUT // MAIL is een Zero-Disk Rust SMTP-privacyrouter gebonden aan je ROUT-handle — geen mailbox: 0 mailbodies op schijf. Het adres is een identiteitsrecord, geen huur.",
 h1a="Mail met een handle die ",h1em="van jou blijft",h1b="",
 lead="ROUT // MAIL is een Zero-Disk Rust SMTP-privacyrouter gebonden aan je ROUT-handle — geen mailbox: 0 mailbodies op schijf. Het adres is een identiteitsrecord, geen huur.",
 bullets=["Een vrijgegeven handle wordt voor altijd getombstoned en nooit aan iemand anders gegeven.",
  "Passkey-aanmelding via ROUT. Geen wachtwoord om te phishen, geen gedeelde cookie met andere producten.",
  "Eerlijke status: deze statische site is lokaal gebouwd en geverifieerd; hij is nog niet gedeployed en adressen zijn nog niet open voor aanmelding."],
 signup="Aanmelden of registreren op rout.be", status="Status: pre-launch. Artefactondertekening: pre-Fase-0 (niet ondertekend). Zie security-status.json.",
 js="0 cookies · 0 externe verzoeken · JavaScript alleen op de Inspector-pagina (progressive enhancement; elke andere pagina werkt met JavaScript uit)",
 tier1="Tier 1 · geverifieerde handle",tier1n="Gebonden aan een ROUT-identiteitsrecord. Het stempel is het record, geen badge die je kunt kopen.",
 tier2="Tier 2 · pseudoniem",tier2n="Onkoppelbaar by design. Geen naam, geen handle, geen verwijzing naar Tier 1.",
 tier34="Tier 3 is een intrekbare reverse-alias per correspondent. Tier 4 is getombstoned: vrijgegeven, gepensioneerd, nooit opnieuw uitgegeven.",
 explore="Lees de architectuur",explore2="Lees het beveiligingsmodel",
 legal_h="Juridisch", legal_b=["Uitgever: ROUT / Delplanche. Contact: hallo@rout.be.",
  "ROUT // MAIL wordt nog niet als dienst aangeboden. Niets op deze site is een aanbod, een prijs of een leverdatum.",
  "Handles worden bij vrijgave getombstoned en nooit hergebruikt. De bindende voorwaarden staan hier vóór het eerste adres wordt uitgegeven — niet erna."],
 priv_h="Privacy", priv_b=["Deze statische site zet 0 cookies, laadt 0 externe verzoeken en draait JavaScript alleen op de Inspector-pagina, lokaal in je browser. Wat je in de Inspector typt, verlaat je toestel niet.",
  "De webserver die deze site zal hosten kan verzoeken loggen voor beveiliging en operatie; de exacte bewaartermijn staat hier vóór de lancering.",
  "Vragen: hallo@rout.be."],
 insp_h="Inspector — SMTP-beleid, lokaal", insp_em="lokaal",
 insp_b="Vijf SMTP-scenario's en een E2EE-ledger, geëvalueerd door een kleine Rust/WebAssembly-kernel op dit toestel — de beleids-state-machine, CRLF-check, PADME-bucket en HMAC draaien allemaal in WASM; JavaScript rendert alleen het resultaat. Zonder JavaScript/WebAssembly leest elk scenario hieronder nog volledig; er wordt hoe dan ook niets verstuurd.",
 insp_label="Ruwe headers", insp_btn="Controleer lokaal", insp_padme="Berichtgrootte (bytes) → PADME-bucket",
 scen_h="Vijf scenario's", scen_note="Kies een scenario. Met JavaScript aan wordt het verdict live berekend door de WASM-kernel; met JavaScript uit staat hetzelfde verdict in elke kaart gedrukt.",
 ledger_h="E2EE-ledger — wat de server ziet",
 ledger_b="Schakel tussen serverbeeld en toestelbeeld. De server bewaart helemaal geen mailbody; alleen een optioneel compact, lokaal versleuteld ontvangstbewijs (PADME-gepadded, zonder mailinhoud) kan in de E2EE Delivery Ledger staan. De lengtes hieronder worden berekend door de WASM-kernel (statische waarden zonder JavaScript).",
 ledger_server="Serverbeeld",ledger_device="Toestelbeeld",
 ledger_srv_note="Alleen ontvangstbewijs-ciphertext. Geen onderwerp, geen body, geen mail op schijf.",
 ledger_dev_note="Plaintext, ontsleuteld op het toestel met een sleutel die het toestel nooit verlaat.",
 e404_h="Niet gevonden", e404_b="Dit adres bestaat niet — en bij ROUT // MAIL wordt een adres dat ophoudt te bestaan nooit aan iemand anders gegeven.",
 e50x_h="Tijdelijk onbeschikbaar", e50x_b="De dienst is nu onbeschikbaar. Je handle en je mail worden niet geraakt doordat een webpagina down is."),
"fr": dict(home="Accueil",arch="Architecture",sec="Sécurité",legal="Mentions légales",privacy="Confidentialité",inspector="Inspecteur",dark="Sombre",
 title="Un e-mail avec un identifiant qui reste le vôtre — ROUT // MAIL",
 desc="ROUT // MAIL est un routeur SMTP Rust Zero-Disk de confidentialité lié à votre identifiant ROUT — pas une boîte aux lettres : 0 corps de message sur disque. L'adresse est un enregistrement d'identité, pas une location.",
 h1a="Un e-mail avec un identifiant qui ",h1em="reste le vôtre",h1b="",
 lead="ROUT // MAIL est un routeur SMTP Rust Zero-Disk de confidentialité lié à votre identifiant ROUT — pas une boîte aux lettres : 0 corps de message sur disque. L'adresse est un enregistrement d'identité, pas une location.",
 bullets=["Un identifiant libéré est mis en tombe pour toujours et n'est jamais donné à quelqu'un d'autre.",
  "Connexion par passkey via ROUT. Aucun mot de passe à hameçonner, aucun cookie partagé avec d'autres produits.",
  "État honnête : ce site statique est construit et vérifié localement ; il n'est pas encore déployé et les adresses ne sont pas ouvertes à l'inscription."],
 signup="Se connecter ou s'inscrire sur rout.be", status="État : pré-lancement. Signature des artefacts : pré-Phase-0 (non signée). Voir security-status.json.",
 js="0 cookie · 0 requête externe · JavaScript uniquement sur la page Inspecteur (amélioration progressive ; toutes les autres pages fonctionnent sans JavaScript)",
 tier1="Tier 1 · identifiant vérifié",tier1n="Lié à un enregistrement d'identité ROUT. Le tampon est l'enregistrement, pas un badge à acheter.",
 tier2="Tier 2 · pseudonyme",tier2n="Non liable par conception. Ni nom, ni identifiant, ni renvoi vers le Tier 1.",
 tier34="Le Tier 3 est un alias inverse révocable, dérivé par correspondant. Le Tier 4 est en tombe : libéré, retiré, jamais réémis.",
 explore="Lire l'architecture",explore2="Lire le modèle de sécurité",
 legal_h="Mentions légales", legal_b=["Éditeur : ROUT / Delplanche. Contact : hallo@rout.be.",
  "ROUT // MAIL n'est pas encore proposé comme service. Rien sur ce site n'est une offre, un prix ou une date de livraison.",
  "Les identifiants libérés sont mis en tombe et jamais recyclés. Les conditions contraignantes seront publiées ici avant l'émission de la première adresse — pas après."],
 priv_h="Confidentialité", priv_b=["Ce site statique dépose 0 cookie, charge 0 requête externe et n'exécute JavaScript que sur la page Inspecteur, localement dans votre navigateur. Ce que vous tapez dans l'Inspecteur ne quitte pas votre appareil.",
  "Le serveur web qui hébergera ce site peut journaliser les requêtes pour la sécurité et l'exploitation ; la durée exacte sera indiquée ici avant le lancement.",
  "Questions : hallo@rout.be."],
 insp_h="Inspecteur — politique SMTP, en local", insp_em="en local",
 insp_b="Cinq scénarios SMTP et un registre E2EE, évalués par un petit noyau Rust/WebAssembly sur cet appareil — la machine à états de la politique, le contrôle CRLF, le bucket PADME et le HMAC tournent tous en WASM ; JavaScript ne fait qu'afficher le résultat. Sans JavaScript/WebAssembly, chaque scénario ci-dessous se lit encore en entier ; rien n'est envoyé dans les deux cas.",
 insp_label="En-têtes bruts", insp_btn="Vérifier en local", insp_padme="Taille du message (octets) → bucket PADME",
 scen_h="Cinq scénarios", scen_note="Choisissez un scénario. Avec JavaScript, le verdict est calculé en direct par le noyau WASM ; sans JavaScript, le même verdict est imprimé dans chaque carte.",
 ledger_h="Registre E2EE — ce que voit le serveur",
 ledger_b="Basculez entre la vue serveur et la vue appareil. Le serveur ne stocke aucun corps de message ; seul un reçu de livraison compact, chiffré localement et rembourré PADME (sans contenu) peut figurer au registre E2EE. Les longueurs ci-dessous sont calculées par le noyau WASM (valeurs statiques sans JavaScript).",
 ledger_server="Vue serveur",ledger_device="Vue appareil",
 ledger_srv_note="Reçu chiffré uniquement. Ni objet, ni corps, aucun e-mail sur disque.",
 ledger_dev_note="Texte en clair, déchiffré sur l'appareil avec une clé qui ne le quitte jamais.",
 e404_h="Introuvable", e404_b="Cette adresse n'existe pas — et chez ROUT // MAIL, une adresse qui cesse d'exister n'est jamais donnée à quelqu'un d'autre.",
 e50x_h="Temporairement indisponible", e50x_b="Le service est indisponible pour le moment. Votre identifiant et vos e-mails ne sont pas affectés par l'indisponibilité d'une page web."),
"de": dict(home="Start",arch="Architektur",sec="Sicherheit",legal="Rechtliches",privacy="Datenschutz",inspector="Inspektor",dark="Dunkel",
 title="Mail mit einem Handle, der Ihrer bleibt — ROUT // MAIL",
 desc="ROUT // MAIL ist ein Zero-Disk Rust SMTP-Privacy-Router, gebunden an Ihren ROUT-Handle — kein Postfach: 0 Mail-Bodies auf der Platte. Die Adresse ist ein Identitätsdatensatz, keine Miete.",
 h1a="Mail mit einem Handle, der ",h1em="Ihrer bleibt",h1b="",
 lead="ROUT // MAIL ist ein Zero-Disk Rust SMTP-Privacy-Router, gebunden an Ihren ROUT-Handle — kein Postfach: 0 Mail-Bodies auf der Platte. Die Adresse ist ein Identitätsdatensatz, keine Miete.",
 bullets=["Ein freigegebener Handle wird für immer tombstoned und nie an jemand anderen vergeben.",
  "Passkey-Anmeldung über ROUT. Kein Passwort zum Phishen, kein geteiltes Cookie mit anderen Produkten.",
  "Ehrlicher Status: Diese statische Site ist lokal gebaut und verifiziert; sie ist noch nicht deployed und Adressen sind noch nicht für die Anmeldung geöffnet."],
 signup="Anmelden oder registrieren auf rout.be", status="Status: Pre-Launch. Artefaktsignierung: Pre-Phase-0 (unsigniert). Siehe security-status.json.",
 js="0 Cookies · 0 externe Anfragen · JavaScript nur auf der Inspektor-Seite (progressive enhancement; jede andere Seite funktioniert mit deaktiviertem JavaScript)",
 tier1="Tier 1 · verifizierter Handle",tier1n="Gebunden an einen ROUT-Identitätsdatensatz. Der Stempel ist der Datensatz, kein kaufbares Abzeichen.",
 tier2="Tier 2 · pseudonym",tier2n="Per Design nicht verknüpfbar. Kein Name, kein Handle, kein Verweis auf Tier 1.",
 tier34="Tier 3 ist ein widerrufbarer Reverse-Alias pro Korrespondent. Tier 4 ist tombstoned: freigegeben, stillgelegt, nie neu vergeben.",
 explore="Architektur lesen",explore2="Sicherheitsmodell lesen",
 legal_h="Rechtliches", legal_b=["Herausgeber: ROUT / Delplanche. Kontakt: hallo@rout.be.",
  "ROUT // MAIL wird noch nicht als Dienst angeboten. Nichts auf dieser Site ist ein Angebot, ein Preis oder ein Lieferdatum.",
  "Handles werden bei Freigabe tombstoned und nie wiederverwendet. Die verbindlichen Bedingungen stehen hier, bevor die erste Adresse ausgegeben wird — nicht danach."],
 priv_h="Datenschutz", priv_b=["Diese statische Site setzt 0 Cookies, lädt 0 externe Anfragen und führt JavaScript nur auf der Inspektor-Seite aus, lokal in Ihrem Browser. Was Sie in den Inspektor tippen, verlässt Ihr Gerät nicht.",
  "Der Webserver, der diese Site hosten wird, kann Anfragen für Sicherheit und Betrieb protokollieren; die genaue Aufbewahrungsdauer steht hier vor dem Launch.",
  "Fragen: hallo@rout.be."],
 insp_h="Inspektor — SMTP-Policy, lokal", insp_em="lokal",
 insp_b="Fünf SMTP-Szenarien und ein E2EE-Ledger, ausgewertet von einem kleinen Rust/WebAssembly-Kernel auf diesem Gerät — die Policy-State-Machine, der CRLF-Check, der PADME-Bucket und der HMAC laufen alle in WASM; JavaScript rendert nur das Ergebnis. Ohne JavaScript/WebAssembly liest sich jedes Szenario unten noch vollständig; in beiden Fällen wird nichts gesendet.",
 insp_label="Rohe Header", insp_btn="Lokal prüfen", insp_padme="Nachrichtengröße (Bytes) → PADME-Bucket",
 scen_h="Fünf Szenarien", scen_note="Wählen Sie ein Szenario. Mit JavaScript wird das Urteil live vom WASM-Kernel berechnet; ohne JavaScript steht dasselbe Urteil in jeder Karte gedruckt.",
 ledger_h="E2EE-Ledger — was der Server sieht",
 ledger_b="Wechseln Sie zwischen Server- und Geräteansicht. Der Server speichert gar keinen Mail-Body; nur ein optionaler kompakter, lokal verschlüsselter Zustellbeleg (PADME-gepolstert, ohne Mailinhalt) kann im E2EE Delivery Ledger stehen. Die Längen unten berechnet der WASM-Kernel (statische Werte ohne JavaScript).",
 ledger_server="Serveransicht",ledger_device="Geräteansicht",
 ledger_srv_note="Nur Beleg-Ciphertext. Kein Betreff, kein Body, keine Mail auf der Platte.",
 ledger_dev_note="Plaintext, auf dem Gerät entschlüsselt mit einem Schlüssel, der es nie verlässt.",
 e404_h="Nicht gefunden", e404_b="Diese Adresse existiert nicht — und bei ROUT // MAIL wird eine Adresse, die aufhört zu existieren, nie an jemand anderen vergeben.",
 e50x_h="Vorübergehend nicht verfügbar", e50x_b="Der Dienst ist gerade nicht verfügbar. Ihr Handle und Ihre Mail sind nicht davon betroffen, dass eine Webseite down ist."),
}

# Architecture / Security / Inspector scenario content, 4 languages.
# Section = (title, [paragraphs], table|None, [bullets]|None); table = (headers, rows).
ARCH = {
"en": ("Architecture — zero-disk by design", "zero-disk",
 "How ROUT // MAIL is designed to work. This is a pre-launch design record, not a live service: nothing here is deployed yet, and no address can be opened today.",
 [("Zero-Disk Rust SMTP",
   ["The SMTP edge is a memory-safe Rust daemon with one hard rule: plaintext never touches disk. An incoming message is held only in RAM while policy runs, optionally encrypted in RAM with OpenPGP (RFC 9580/9788), and forwarded to your own inbox. No mailbox, no mail body on disk, no spool to leak, seize, or back up; only a compact locally encrypted delivery receipt (PADME-padded, no mail content) may optionally be kept in the E2EE Delivery Ledger.",
    "The trade-off is honest and deliberate: RAM is finite, so message size and rate limits fail closed with a temporary SMTP error, and a crash before acceptance means the sending server retries — standard SMTP semantics — instead of a silent loss from a half-written spool file."],
   None, None),
  ("The four tiers",
   ["One handle, four kinds of address, four different promises. The tier is part of the address itself, so a correspondent can see what kind of record they are writing to."],
   (["Tier", "Example", "Promise"],
    [["1", "alex.vermeer@routmail.eu", "Verified handle bound to a ROUT identity record"],
     ["2", "kestrel4827@u.routmail.eu", "Pseudonymous, unlinkable to Tier 1 by design"],
     ["3", "reverse-alias (HMAC-derived)", "Per-correspondent, revocable without changing the handle"],
     ["4", "tombstoned", "Released and retired; never reissued to anyone"]]),
   None),
  ("Role split: three origins, three jobs",
   ["Each origin holds only what its job requires. A compromise of the public site yields no keys; a compromise of the account origin yields no mail."],
   (["Origin", "Job", "Holds"],
    [["routmail.eu", "Public archive site (this site)", "Static pages, 0 cookies, no keys, no mail"],
     ["app.routmail.eu", "Account and settings, isolated origin", "OIDC + PKCE + DPoP session; no mail keys"],
     ["rout.be", "Identity: passkeys and handle registry", "The handle record every tier binds to"]]),
   None),
  ("Message path",
   [], None,
   ["SMTP session opens; sender policy runs before DATA (pinning, default-deny, DMARC).",
    "Raw bytes are checked for smuggling shapes — bare LF, obs-fold, control bytes — and rejected, not repaired.",
    "Accepted mail exists only in RAM, is optionally OpenPGP-encrypted in RAM, and is forwarded to your own inbox.",
    "No mail body reaches disk. Only an optional PADME-padded encrypted delivery receipt may be stored."]),
  ("Honest status",
   ["Pre-launch. This site is built and verified locally and is not deployed; addresses are not open; artifact signing is pre-Fase-0 (unsigned). The Inspector page runs this policy model locally in your browser so the design can be checked, not just read."],
   None, None)]),
"nl": ("Architectuur — zero-disk by design", "zero-disk",
 "Hoe ROUT // MAIL ontworpen is om te werken. Dit is een pre-launch ontwerpverslag, geen live dienst: niets hier is al gedeployed en er kan vandaag geen adres worden geopend.",
 [("Zero-Disk Rust SMTP",
   ["De SMTP-edge is een memory-safe Rust-daemon met één harde regel: plaintext raakt nooit de schijf. Een binnenkomend bericht wordt alleen in RAM gehouden terwijl het beleid draait, optioneel in RAM met OpenPGP (RFC 9580/9788) versleuteld, en doorgestuurd naar je eigen inbox. Geen mailbox, 0 mailbodies op schijf, geen spool die kan lekken of in beslag worden genomen; alleen een compact lokaal versleuteld ontvangstbewijs (PADME-gepadded, zonder mailinhoud) kan optioneel in de E2EE Delivery Ledger staan.",
    "De afweging is eerlijk en bewust: RAM is eindig, dus berichtgrootte- en ratelimieten falen gesloten met een tijdelijke SMTP-fout, en een crash vóór acceptatie betekent dat de verzendende server opnieuw probeert — standaard SMTP-semantiek — in plaats van stil verlies uit een half geschreven spoolbestand."],
   None, None),
  ("De vier tiers",
   ["Eén handle, vier soorten adres, vier verschillende beloftes. De tier maakt deel uit van het adres zelf, zodat een correspondent ziet naar wat voor record hij schrijft."],
   (["Tier", "Voorbeeld", "Belofte"],
    [["1", "alex.vermeer@routmail.eu", "Geverifieerde handle gebonden aan een ROUT-identiteitsrecord"],
     ["2", "kestrel4827@u.routmail.eu", "Pseudoniem, by design onkoppelbaar aan Tier 1"],
     ["3", "reverse-alias (HMAC-afgeleid)", "Per correspondent, intrekbaar zonder de handle te wijzigen"],
     ["4", "getombstoned", "Vrijgegeven en gepensioneerd; nooit opnieuw uitgegeven"]]),
   None),
  ("Rolverdeling: drie origins, drie taken",
   ["Elke origin bewaart alleen wat zijn taak vereist. Een compromis van de publieke site levert geen sleutels op; een compromis van de account-origin levert geen mail op."],
   (["Origin", "Taak", "Bewart"],
    [["routmail.eu", "Publieke archiefsite (deze site)", "Statische pagina's, 0 cookies, geen sleutels, geen mail"],
     ["app.routmail.eu", "Account en instellingen, geïsoleerde origin", "OIDC + PKCE + DPoP-sessie; geen mailsleutels"],
     ["rout.be", "Identiteit: passkeys en handle-register", "Het handle-record waaraan elke tier bindt"]]),
   None),
  ("Berichtpad",
   [], None,
   ["SMTP-sessie opent; verzendersbeleid draait vóór DATA (pinning, default-deny, DMARC).",
    "Ruwe bytes worden gecontroleerd op smuggling-vormen — kale LF, obs-fold, controlebytes — en geweigerd, niet gerepareerd.",
    "Geaccepteerde mail bestaat alleen in RAM, wordt optioneel in RAM met OpenPGP versleuteld en doorgestuurd naar je eigen inbox.",
    "Geen mailbody bereikt de schijf. Alleen een optioneel PADME-gepadded versleuteld ontvangstbewijs kan worden bewaard."]),
  ("Eerlijke status",
   ["Pre-launch. Deze site is lokaal gebouwd en geverifieerd en is niet gedeployed; adressen zijn niet open; artefactondertekening is pre-Fase-0 (niet ondertekend). De Inspector-pagina draait dit beleidsmodel lokaal in je browser, zodat het ontwerp gecontroleerd kan worden, niet alleen gelezen."],
   None, None)]),
"fr": ("Architecture — zero-disk par conception", "zero-disk",
 "Comment ROUT // MAIL est conçu pour fonctionner. Ceci est un dossier de conception pré-lancement, pas un service en ligne : rien ici n'est encore déployé et aucune adresse ne peut être ouverte aujourd'hui.",
 [("SMTP Rust Zero-Disk",
   ["La bordure SMTP est un démon Rust memory-safe avec une règle dure : le texte en clair ne touche jamais le disque. Un message entrant n'est gardé qu'en RAM pendant que la politique s'exécute, éventuellement chiffré en RAM avec OpenPGP (RFC 9580/9788), puis transmis à votre propre boîte. Aucune boîte aux lettres, 0 corps sur disque, aucun spool à fuiter ou saisir ; seul un reçu de livraison compact chiffré localement (rembourré PADME, sans contenu) peut figurer au registre E2EE.",
    "Le compromis est honnête et délibéré : la RAM est finie, donc les limites de taille et de débit échouent fermées avec une erreur SMTP temporaire, et un crash avant acceptation signifie que le serveur émetteur réessaie — sémantique SMTP standard — au lieu d'une perte silencieuse dans un fichier spool à moitié écrit."],
   None, None),
  ("Les quatre tiers",
   ["Un identifiant, quatre sortes d'adresses, quatre promesses différentes. Le tier fait partie de l'adresse elle-même, pour qu'un correspondant voie à quel type d'enregistrement il écrit."],
   (["Tier", "Exemple", "Promesse"],
    [["1", "alex.vermeer@routmail.eu", "Identifiant vérifié lié à un enregistrement d'identité ROUT"],
     ["2", "kestrel4827@u.routmail.eu", "Pseudonyme, non liable au Tier 1 par conception"],
     ["3", "alias inverse (dérivé HMAC)", "Par correspondant, révocable sans changer l'identifiant"],
     ["4", "en tombe", "Libéré et retiré ; jamais réémis à qui que ce soit"]]),
   None),
  ("Répartition des rôles : trois origines, trois tâches",
   ["Chaque origine ne détient que ce que sa tâche exige. Une compromission du site public ne livre aucune clé ; une compromission de l'origine compte ne livre aucun e-mail."],
   (["Origine", "Tâche", "Détient"],
    [["routmail.eu", "Site d'archive public (ce site)", "Pages statiques, 0 cookie, aucune clé, aucun e-mail"],
     ["app.routmail.eu", "Compte et réglages, origine isolée", "Session OIDC + PKCE + DPoP ; aucune clé de courrier"],
     ["rout.be", "Identité : passkeys et registre d'identifiants", "L'enregistrement auquel chaque tier se lie"]]),
   None),
  ("Chemin du message",
   [], None,
   ["La session SMTP s'ouvre ; la politique émetteur s'exécute avant DATA (pinning, default-deny, DMARC).",
    "Les octets bruts sont contrôlés pour les formes de contrebande — LF seul, obs-fold, octets de contrôle — et rejetés, pas réparés.",
    "Le courrier accepté n'existe qu'en RAM, est éventuellement chiffré OpenPGP en RAM, puis transmis à votre propre boîte.",
    "Aucun corps de message n'atteint le disque. Seul un reçu de livraison chiffré rembourré PADME peut être conservé."]),
  ("État honnête",
   ["Pré-lancement. Ce site est construit et vérifié localement et n'est pas déployé ; les adresses ne sont pas ouvertes ; la signature des artefacts est pré-Phase-0 (non signée). La page Inspecteur exécute ce modèle de politique localement dans votre navigateur, pour que la conception puisse être vérifiée, pas seulement lue."],
   None, None)]),
"de": ("Architektur — Zero-Disk by Design", "zero-disk",
 "Wie ROUT // MAIL entworfen ist zu funktionieren. Dies ist ein Pre-Launch-Designprotokoll, kein Live-Dienst: Nichts hier ist deployed, und heute kann keine Adresse geöffnet werden.",
 [("Zero-Disk Rust SMTP",
   ["Die SMTP-Edge ist ein memory-sicherer Rust-Daemon mit einer harten Regel: Plaintext berührt nie die Platte. Eine eingehende Nachricht wird nur im RAM gehalten, während die Policy läuft, optional im RAM mit OpenPGP (RFC 9580/9788) verschlüsselt und an Ihr eigenes Postfach weitergeleitet. Kein Postfach, 0 Mail-Bodies auf der Platte, kein Spool zum Leaken oder Beschlagnahmen; nur ein kompakter lokal verschlüsselter Zustellbeleg (PADME-gepolstert, ohne Mailinhalt) darf optional im E2EE Delivery Ledger stehen.",
    "Der Kompromiss ist ehrlich und bewusst: RAM ist endlich, also schlagen Größen- und Ratenlimits geschlossen mit einem temporären SMTP-Fehler fehl, und ein Crash vor der Annahme bedeutet, dass der sendende Server es erneut versucht — Standard-SMTP-Semantik — statt eines stillen Verlusts aus einer halb geschriebenen Spool-Datei."],
   None, None),
  ("Die vier Tiers",
   ["Ein Handle, vier Adressarten, vier verschiedene Versprechen. Die Tier ist Teil der Adresse selbst, damit ein Korrespondent sieht, an welche Art von Datensatz er schreibt."],
   (["Tier", "Beispiel", "Versprechen"],
    [["1", "alex.vermeer@routmail.eu", "Verifizierter Handle, gebunden an einen ROUT-Identitätsdatensatz"],
     ["2", "kestrel4827@u.routmail.eu", "Pseudonym, per Design nicht mit Tier 1 verknüpfbar"],
     ["3", "Reverse-Alias (HMAC-abgeleitet)", "Pro Korrespondent, widerrufbar ohne den Handle zu ändern"],
     ["4", "tombstoned", "Freigegeben und stillgelegt; nie neu vergeben"]]),
   None),
  ("Rollentrennung: drei Origins, drei Aufgaben",
   ["Jede Origin hält nur, was ihre Aufgabe erfordert. Eine Kompromittierung der öffentlichen Site liefert keine Schlüssel; eine Kompromittierung der Account-Origin liefert keine Mail."],
   (["Origin", "Aufgabe", "Hält"],
    [["routmail.eu", "Öffentliche Archiv-Site (diese Site)", "Statische Seiten, 0 Cookies, keine Schlüssel, keine Mail"],
     ["app.routmail.eu", "Account und Einstellungen, isolierte Origin", "OIDC + PKCE + DPoP-Session; keine Mailschlüssel"],
     ["rout.be", "Identität: Passkeys und Handle-Register", "Der Handle-Datensatz, an den jede Tier bindet"]]),
   None),
  ("Nachrichtenweg",
   [], None,
   ["SMTP-Session öffnet; Sender-Policy läuft vor DATA (Pinning, Default-Deny, DMARC).",
    "Rohe Bytes werden auf Smuggling-Formen geprüft — nacktes LF, Obs-Fold, Steuerbytes — und abgelehnt, nicht repariert.",
    "Akzeptierte Mail existiert nur im RAM, wird optional im RAM OpenPGP-verschlüsselt und an Ihr eigenes Postfach weitergeleitet.",
    "Kein Mail-Body erreicht die Platte. Nur ein optionaler PADME-gepolsterter verschlüsselter Zustellbeleg darf gespeichert werden."]),
  ("Ehrlicher Status",
   ["Pre-Launch. Diese Site ist lokal gebaut und verifiziert und nicht deployed; Adressen sind nicht geöffnet; Artefaktsignierung ist Pre-Phase-0 (unsigniert). Die Inspektor-Seite führt dieses Policy-Modell lokal in Ihrem Browser aus, damit das Design geprüft werden kann, nicht nur gelesen."],
   None, None)]),
}

SEC = {
"en": ("Security — fail closed, or not at all", "fail closed",
 "The security model as designed, including what it does not protect. Pre-launch: these are design commitments to be verified before the first address, not claims about a running service.",
 [("ROUT-POLICY-V2",
   ["One versioned policy decides every SMTP session, in a fixed fail-closed order. If a check cannot run, the answer is no — never a silent pass."],
   None,
   ["Client-signed policy: every policy change is signed locally with a hybrid Ed25519 AND ML-DSA-65 signature (passkey envelope, monotone epoch, Native-Only Policy Lock) — a compromised web server or database cannot silently add a BCC, swap a PGP key, or roll policy back.",
    "Smuggling shape first: bare LF, bare CR, obs-fold or control bytes → 550 5.5.2, before any trust check.",
    "Key pinning second: a sender key that does not match the pinned key → 550, even when DMARC passes.",
    "Default-deny third: a sender who is not allowlisted for that address → 550 before DATA.",
    "DMARC enforced, not observed: alignment failure under p=reject → 550.",
    "No plaintext on disk, ever; handles tombstoned forever, never recycled."]),
  ("Native-Only Lock",
   ["Policy and decryption keys exist only in native apps, in platform secure storage. The browser never holds a policy or mail key: app.routmail.eu is for account and settings on an isolated origin, and there is no webmail key escrow to phish, leak, or be compelled to hand over.",
    "The cost is convenience, stated plainly: reading mail requires a native client, and losing every device means recovery through the ROUT passkey record — not a password reset link in someone else's inbox."],
   None, None),
  ("Honest threat model",
   ["A model that claims everything protects nothing. This is the boundary as designed."],
   (["Protects against", "Does not protect against"],
    [["Mail at rest: server holds no mail body; at most a PADME-padded encrypted delivery receipt", "A compromised endpoint: malware on the device sees plaintext"],
     ["Handle recycling and impersonation by reissue", "The correspondent's copy: their server, their rules"],
     ["SMTP smuggling and parser differentials (bare LF)", "Metadata: timing and correspondents are visible to the network; PADME blurs size only"],
     ["Phished passwords: passkeys, no shared cookies", "Coercion and lawful compulsion directed at the person, not the server"]]),
   None),
  ("RFC matrix",
   ["Status is honest: every row is a design target or a locally modelled check until launch verification. Nothing below is claimed live."],
   (["RFC", "Area", "Status"],
    [["RFC 5321", "SMTP", "Design target"],
     ["RFC 5322", "Message format, 998-octet lines", "Modelled in Inspector"],
     ["RFC 7208", "SPF", "Design target"],
     ["RFC 6376", "DKIM", "Design target"],
     ["RFC 7489", "DMARC p=reject", "Modelled in Inspector"],
     ["RFC 8461", "MTA-STS", "Design target"],
     ["RFC 8460", "TLS-RPT", "Design target"],
     ["RFC 7672", "DANE for SMTP", "Design target"],
     ["RFC 8617", "ARC", "Design target"],
     ["RFC 6531", "SMTPUTF8", "Design target"],
     ["RFC 8689", "REQUIRETLS", "Design target"],
     ["RFC 8058", "One-click unsubscribe", "Design target"]]),
   None),
  ("Status and contact",
   ["Pre-launch, not deployed, artifact signing pre-Fase-0 (unsigned) — see security-status.json. Security contact: hallo@rout.be, also in /.well-known/security.txt."],
   None, None)]),
"nl": ("Beveiliging — fail closed, of helemaal niet", "fail closed",
 "Het beveiligingsmodel zoals ontworpen, inclusief wat het niet beschermt. Pre-launch: dit zijn ontwerpbeloftes die vóór het eerste adres geverifieerd moeten worden, geen claims over een draaiende dienst.",
 [("ROUT-POLICY-V2",
   ["Eén geversioneerd beleid beslist over elke SMTP-sessie, in een vaste fail-closed volgorde. Als een controle niet kan draaien, is het antwoord nee — nooit een stille pass."],
   None,
   ["Client-gesigneerd beleid: elke beleidswijziging wordt lokaal ondertekend met een hybride Ed25519- EN ML-DSA-65-handtekening (passkey-envelope, monotone epoch, Native-Only Policy Lock) — een gecompromitteerde webserver of database kan geen stille BCC toevoegen, PGP-sleutel wisselen of beleid terugdraaien.",
    "Smuggling-vorm eerst: kale LF, kale CR, obs-fold of controlebytes → 550 5.5.2, vóór elke vertrouwenscontrole.",
    "Key-pinning tweede: een verzenderssleutel die niet overeenkomt met de gepinde sleutel → 550, ook als DMARC slaagt.",
    "Default-deny derde: een verzender die niet op de allowlist van dat adres staat → 550 vóór DATA.",
    "DMARC afgedwongen, niet geobserveerd: alignment-falen onder p=reject → 550.",
    "Nooit plaintext op schijf; handles voor altijd getombstoned, nooit hergebruikt."]),
  ("Native-Only Lock",
   ["Beleids- en ontsleutelingssleutels bestaan alleen in native apps, in platform secure storage. De browser bewaart nooit een beleids- of mailsleutel: app.routmail.eu is voor account en instellingen op een geïsoleerde origin, en er is geen webmail key-escrow om te phishen, te lekken of gedwongen af te geven.",
    "De kost is gemak, eerlijk gezegd: mail lezen vereist een native client, en elk toestel verliezen betekent herstel via het ROUT-passkey-record — geen wachtwoord-resetlink in iemands anders inbox."],
   None, None),
  ("Eerlijk dreigingsmodel",
   ["Een model dat alles claimt, beschermt niets. Dit is de grens zoals ontworpen."],
   (["Beschermt tegen", "Beschermt niet tegen"],
    [["Mail at rest: server bewaart geen mailbody; hooguit een PADME-gepadded versleuteld ontvangstbewijs", "Een gecompromitteerd eindpunt: malware op het toestel ziet plaintext"],
     ["Handle-hergebruik en impersonatie door heruitgifte", "De kopie van de correspondent: hun server, hun regels"],
     ["SMTP-smuggling en parser-differentiëlen (kale LF)", "Metadata: timing en correspondenten zijn zichtbaar voor het netwerk; PADME vervaagt alleen de grootte"],
     ["Gephishte wachtwoorden: passkeys, geen gedeelde cookies", "Dwang en wettelijke dwang gericht op de persoon, niet de server"]]),
   None),
  ("RFC-matrix",
   ["Status is eerlijk: elke rij is een ontwerpdoel of een lokaal gemodelleerde controle tot de launch-verificatie. Niets hieronder wordt als live geclaimd."],
   (["RFC", "Gebied", "Status"],
    [["RFC 5321", "SMTP", "Ontwerpdoel"],
     ["RFC 5322", "Berichtformaat, regels van 998 bytes", "Gemodelleerd in Inspector"],
     ["RFC 7208", "SPF", "Ontwerpdoel"],
     ["RFC 6376", "DKIM", "Ontwerpdoel"],
     ["RFC 7489", "DMARC p=reject", "Gemodelleerd in Inspector"],
     ["RFC 8461", "MTA-STS", "Ontwerpdoel"],
     ["RFC 8460", "TLS-RPT", "Ontwerpdoel"],
     ["RFC 7672", "DANE voor SMTP", "Ontwerpdoel"],
     ["RFC 8617", "ARC", "Ontwerpdoel"],
     ["RFC 6531", "SMTPUTF8", "Ontwerpdoel"],
     ["RFC 8689", "REQUIRETLS", "Ontwerpdoel"],
     ["RFC 8058", "One-click unsubscribe", "Ontwerpdoel"]]),
   None),
  ("Status en contact",
   ["Pre-launch, niet gedeployed, artefactondertekening pre-Fase-0 (niet ondertekend) — zie security-status.json. Beveiligingscontact: hallo@rout.be, ook in /.well-known/security.txt."],
   None, None)]),
"fr": ("Sécurité — fail closed, ou pas du tout", "fail closed",
 "Le modèle de sécurité tel que conçu, y compris ce qu'il ne protège pas. Pré-lancement : ce sont des engagements de conception à vérifier avant la première adresse, pas des affirmations sur un service en marche.",
 [("ROUT-POLICY-V2",
   ["Une politique versionnée décide de chaque session SMTP, dans un ordre fixe fail-closed. Si un contrôle ne peut pas s'exécuter, la réponse est non — jamais un passage silencieux."],
   None,
   ["Politique signée côté client : chaque changement est signé localement par une signature hybride Ed25519 ET ML-DSA-65 (enveloppe passkey, epoch monotone, Native-Only Policy Lock) — un serveur web ou une base compromise ne peut ni ajouter un BCC silencieux, ni échanger une clé PGP, ni revenir en arrière.",
    "Forme de contrebande d'abord : LF seul, CR seul, obs-fold ou octets de contrôle → 550 5.5.2, avant tout contrôle de confiance.",
    "Pinning de clé ensuite : une clé émetteur qui ne correspond pas à la clé épinglée → 550, même si DMARC passe.",
    "Default-deny en troisième : un émetteur non autorisé pour cette adresse → 550 avant DATA.",
    "DMARC appliqué, pas observé : échec d'alignement sous p=reject → 550.",
    "Jamais de texte en clair sur disque ; identifiants en tombe pour toujours, jamais recyclés."]),
  ("Native-Only Lock",
   ["Les clés de politique et de déchiffrement n'existent que dans les applications natives, dans le stockage sécurisé de la plateforme. Le navigateur ne détient jamais de clé de politique ou de courrier : app.routmail.eu sert au compte et aux réglages sur une origine isolée, et il n'y a aucun séquestre de clé webmail à hameçonner, fuiter ou remettre sous contrainte.",
    "Le coût est la commodité, dit franchement : lire son courrier exige un client natif, et perdre tous ses appareils signifie une récupération via l'enregistrement passkey ROUT — pas un lien de réinitialisation dans la boîte de quelqu'un d'autre."],
   None, None),
  ("Modèle de menace honnête",
   ["Un modèle qui prétend tout ne protège rien. Voici la frontière telle que conçue."],
   (["Protège contre", "Ne protège pas contre"],
    [["Courrier au repos : le serveur ne détient aucun corps ; au plus un reçu chiffré rembourré PADME", "Un terminal compromis : un malware sur l'appareil voit le texte en clair"],
     ["Recyclage d'identifiant et usurpation par réémission", "La copie du correspondant : son serveur, ses règles"],
     ["Contrebande SMTP et différentiels d'analyseurs (LF seul)", "Métadonnées : horaires et correspondants visibles du réseau ; PADME ne brouille que la taille"],
     ["Mots de passe hameçonnés : passkeys, aucun cookie partagé", "Coercition et contrainte légale dirigées vers la personne, pas le serveur"]]),
   None),
  ("Matrice RFC",
   ["Le statut est honnête : chaque ligne est un objectif de conception ou un contrôle modélisé localement jusqu'à la vérification de lancement. Rien ci-dessous n'est prétendu en ligne."],
   (["RFC", "Domaine", "Statut"],
    [["RFC 5321", "SMTP", "Objectif de conception"],
     ["RFC 5322", "Format de message, lignes de 998 octets", "Modélisé dans l'Inspecteur"],
     ["RFC 7208", "SPF", "Objectif de conception"],
     ["RFC 6376", "DKIM", "Objectif de conception"],
     ["RFC 7489", "DMARC p=reject", "Modélisé dans l'Inspecteur"],
     ["RFC 8461", "MTA-STS", "Objectif de conception"],
     ["RFC 8460", "TLS-RPT", "Objectif de conception"],
     ["RFC 7672", "DANE pour SMTP", "Objectif de conception"],
     ["RFC 8617", "ARC", "Objectif de conception"],
     ["RFC 6531", "SMTPUTF8", "Objectif de conception"],
     ["RFC 8689", "REQUIRETLS", "Objectif de conception"],
     ["RFC 8058", "Désinscription en un clic", "Objectif de conception"]]),
   None),
  ("État et contact",
   ["Pré-lancement, non déployé, signature des artefacts pré-Phase-0 (non signée) — voir security-status.json. Contact sécurité : hallo@rout.be, aussi dans /.well-known/security.txt."],
   None, None)]),
"de": ("Sicherheit — fail closed, oder gar nicht", "fail closed",
 "Das Sicherheitsmodell wie entworfen, einschließlich dessen, was es nicht schützt. Pre-Launch: Dies sind Designzusagen, die vor der ersten Adresse verifiziert werden müssen, keine Behauptungen über einen laufenden Dienst.",
 [("ROUT-POLICY-V2",
   ["Eine versionierte Policy entscheidet über jede SMTP-Session, in fester Fail-Closed-Reihenfolge. Wenn eine Prüfung nicht laufen kann, ist die Antwort Nein — nie ein stilles Bestehen."],
   None,
   ["Client-signierte Policy: Jede Policy-Änderung wird lokal mit hybrider Ed25519- UND ML-DSA-65-Signatur signiert (Passkey-Envelope, monotone Epoch, Native-Only Policy Lock) — ein kompromittierter Webserver oder eine kompromittierte Datenbank kann kein stilles BCC hinzufügen, keinen PGP-Schlüssel tauschen und keine Policy zurückrollen.",
    "Smuggling-Form zuerst: nacktes LF, nacktes CR, Obs-Fold oder Steuerbytes → 550 5.5.2, vor jeder Vertrauensprüfung.",
    "Key-Pinning zweitens: ein Senderschlüssel, der nicht zum gepinnten Schlüssel passt → 550, auch wenn DMARC besteht.",
    "Default-Deny drittens: ein Sender, der für diese Adresse nicht allowlisted ist → 550 vor DATA.",
    "DMARC durchgesetzt, nicht beobachtet: Alignment-Fehler unter p=reject → 550.",
    "Nie Plaintext auf der Platte; Handles für immer tombstoned, nie wiederverwendet."]),
  ("Native-Only Lock",
   ["Policy- und Entschlüsselungsschlüssel existieren nur in nativen Apps, im Secure Storage der Plattform. Der Browser hält nie einen Policy- oder Mailschlüssel: app.routmail.eu ist für Account und Einstellungen auf einer isolierten Origin, und es gibt kein Webmail-Key-Escrow zum Phishen, Leaken oder erzwungenen Herausgeben.",
    "Der Preis ist Bequemlichkeit, ehrlich gesagt: Mail lesen erfordert einen nativen Client, und der Verlust aller Geräte bedeutet Wiederherstellung über den ROUT-Passkey-Datensatz — kein Passwort-Reset-Link im Postfach eines anderen."],
   None, None),
  ("Ehrliches Bedrohungsmodell",
   ["Ein Modell, das alles behauptet, schützt nichts. Dies ist die Grenze wie entworfen."],
   (["Schützt gegen", "Schützt nicht gegen"],
    [["Mail at rest: Server hält keinen Mail-Body; höchstens einen PADME-gepolsterten verschlüsselten Zustellbeleg", "Ein kompromittiertes Endgerät: Malware auf dem Gerät sieht Plaintext"],
     ["Handle-Recycling und Impersonation durch Neuvergabe", "Die Kopie des Korrespondenten: sein Server, seine Regeln"],
     ["SMTP-Smuggling und Parser-Differenziale (nacktes LF)", "Metadaten: Timing und Korrespondenten sind für das Netzwerk sichtbar; PADME verwischt nur die Größe"],
     ["Gephishte Passwörter: Passkeys, keine geteilten Cookies", "Zwang und rechtliche Zwangsmaßnahmen gegen die Person, nicht den Server"]]),
   None),
  ("RFC-Matrix",
   ["Der Status ist ehrlich: Jede Zeile ist ein Designziel oder eine lokal modellierte Prüfung bis zur Launch-Verifizierung. Nichts unten wird als live behauptet."],
   (["RFC", "Bereich", "Status"],
    [["RFC 5321", "SMTP", "Designziel"],
     ["RFC 5322", "Nachrichtenformat, 998-Oktett-Zeilen", "Im Inspektor modelliert"],
     ["RFC 7208", "SPF", "Designziel"],
     ["RFC 6376", "DKIM", "Designziel"],
     ["RFC 7489", "DMARC p=reject", "Im Inspektor modelliert"],
     ["RFC 8461", "MTA-STS", "Designziel"],
     ["RFC 8460", "TLS-RPT", "Designziel"],
     ["RFC 7672", "DANE für SMTP", "Designziel"],
     ["RFC 8617", "ARC", "Designziel"],
     ["RFC 6531", "SMTPUTF8", "Designziel"],
     ["RFC 8689", "REQUIRETLS", "Designziel"],
     ["RFC 8058", "One-Click-Unsubscribe", "Designziel"]]),
   None),
  ("Status und Kontakt",
   ["Pre-Launch, nicht deployed, Artefaktsignierung Pre-Phase-0 (unsigniert) — siehe security-status.json. Sicherheitskontakt: hallo@rout.be, auch in /.well-known/security.txt."],
   None, None)]),
}

# Inspector scenarios: (title, [transcript steps], static verdict)
SCEN = {
"en": [("DMARC + pinning — PASS",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC alignment pass (RFC 7489), presented key matches the pinned key",
   "Sender allowlisted, raw bytes clean (CRLF mask 0)"],
  "250 2.0.0 accepted — forwarded from RAM to your own inbox; 0 mail bodies on disk"),
 ("Pinning mismatch — 550",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC alignment pass, but the presented key is not the pinned key",
   "Fail closed: a pass on one check never overrides a mismatch on another"],
  "550 pinning mismatch — rejected before DATA"),
 ("Default-deny — sender not allowlisted (OFF) — 550",
  ["MAIL FROM unknown@example.eu → alex.vermeer@routmail.eu",
   "Allowlist for this address: sender absent (OFF)",
   "Default-deny decides before the message body is ever read"],
  "550 default-deny — rejected before DATA"),
 ("Bare-LF smuggling — 550 5.5.2",
  ["Raw bytes contain LF not preceded by CR (Subject: hello<LF>Injected: yes)",
   "Parser differential: two servers would split this message differently",
   "Rejected, not repaired — repair is how smuggling survives"],
  "550 5.5.2 bare LF — CRLF mask 1"),
 ("Reverse-alias HMAC — Tier 3",
  ["HMAC-SHA256(demo key, \"reverse-alias:kestrel4827@u.routmail.eu\")",
   "The alias is derived, not stored as a second identity; revoke it and the handle is untouched",
   "Demo key is public on purpose: anyone can recompute this exact value"],
  "250 alias derived — HMAC " + ALIAS_HMAC)],
"nl": [("DMARC + pinning — PASS",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC-alignment geslaagd (RFC 7489), aangeboden sleutel komt overeen met de gepinde sleutel",
   "Verzender op allowlist, ruwe bytes schoon (CRLF-mask 0)"],
  "250 2.0.0 geaccepteerd — vanuit RAM doorgestuurd naar je eigen inbox; 0 mailbodies op schijf"),
 ("Pinning-mismatch — 550",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC-alignment geslaagd, maar de aangeboden sleutel is niet de gepinde sleutel",
   "Fail closed: een pass op één controle overschrijft nooit een mismatch op een andere"],
  "550 pinning-mismatch — geweigerd vóór DATA"),
 ("Default-deny — verzender niet op allowlist (OFF) — 550",
  ["MAIL FROM unknown@example.eu → alex.vermeer@routmail.eu",
   "Allowlist voor dit adres: verzender afwezig (OFF)",
   "Default-deny beslist voordat de berichtbody ooit gelezen wordt"],
  "550 default-deny — geweigerd vóór DATA"),
 ("Kale-LF-smuggling — 550 5.5.2",
  ["Ruwe bytes bevatten LF niet voorafgegaan door CR (Subject: hello<LF>Injected: yes)",
   "Parser-differentieel: twee servers zouden dit bericht anders splitsen",
   "Geweigerd, niet gerepareerd — reparatie is hoe smuggling overleeft"],
  "550 5.5.2 kale LF — CRLF-mask 1"),
 ("Reverse-alias HMAC — Tier 3",
  ["HMAC-SHA256(demo-sleutel, \"reverse-alias:kestrel4827@u.routmail.eu\")",
   "De alias wordt afgeleid, niet bewaard als tweede identiteit; trek hem in en de handle blijft onaangeroerd",
   "Demo-sleutel is bewust publiek: iedereen kan deze exacte waarde herberekenen"],
  "250 alias afgeleid — HMAC " + ALIAS_HMAC)],
"fr": [("DMARC + pinning — PASS",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "Alignement DMARC réussi (RFC 7489), la clé présentée correspond à la clé épinglée",
   "Émetteur autorisé, octets bruts propres (masque CRLF 0)"],
  "250 2.0.0 accepté — transmis depuis la RAM vers votre propre boîte ; 0 corps sur disque"),
 ("Pinning incompatible — 550",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "Alignement DMARC réussi, mais la clé présentée n'est pas la clé épinglée",
   "Fail closed : un succès sur un contrôle n'écrase jamais un échec sur un autre"],
  "550 pinning incompatible — rejeté avant DATA"),
 ("Default-deny — émetteur non autorisé (OFF) — 550",
  ["MAIL FROM unknown@example.eu → alex.vermeer@routmail.eu",
   "Liste autorisée pour cette adresse : émetteur absent (OFF)",
   "Default-deny décide avant même que le corps soit lu"],
  "550 default-deny — rejeté avant DATA"),
 ("Contrebande LF seul — 550 5.5.2",
  ["Les octets bruts contiennent un LF non précédé d'un CR (Subject: hello<LF>Injected: yes)",
   "Différentiel d'analyseurs : deux serveurs découperaient ce message différemment",
   "Rejeté, pas réparé — la réparation est ce qui laisse survivre la contrebande"],
  "550 5.5.2 LF seul — masque CRLF 1"),
 ("Alias inverse HMAC — Tier 3",
  ["HMAC-SHA256(clé de démo, \"reverse-alias:kestrel4827@u.routmail.eu\")",
   "L'alias est dérivé, pas stocké comme seconde identité ; révoquez-le et l'identifiant reste intact",
   "La clé de démo est publique à dessein : chacun peut recalculer cette valeur exacte"],
  "250 alias dérivé — HMAC " + ALIAS_HMAC)],
"de": [("DMARC + Pinning — PASS",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC-Alignment bestanden (RFC 7489), präsentierter Schlüssel passt zum gepinnten Schlüssel",
   "Sender allowlisted, rohe Bytes sauber (CRLF-Maske 0)"],
  "250 2.0.0 akzeptiert — aus dem RAM an Ihr eigenes Postfach weitergeleitet; 0 Mail-Bodies auf der Platte"),
 ("Pinning-Mismatch — 550",
  ["MAIL FROM sender@example.eu → alex.vermeer@routmail.eu",
   "DMARC-Alignment bestanden, aber der präsentierte Schlüssel ist nicht der gepinnte",
   "Fail closed: Ein Bestehen bei einer Prüfung überschreibt nie einen Mismatch bei einer anderen"],
  "550 Pinning-Mismatch — vor DATA abgelehnt"),
 ("Default-Deny — Sender nicht allowlisted (OFF) — 550",
  ["MAIL FROM unknown@example.eu → alex.vermeer@routmail.eu",
   "Allowlist für diese Adresse: Sender abwesend (OFF)",
   "Default-Deny entscheidet, bevor der Nachrichtenkörper je gelesen wird"],
  "550 Default-Deny — vor DATA abgelehnt"),
 ("Nacktes-LF-Smuggling — 550 5.5.2",
  ["Rohe Bytes enthalten LF ohne vorangehendes CR (Subject: hello<LF>Injected: yes)",
   "Parser-Differenzial: Zwei Server würden diese Nachricht unterschiedlich teilen",
   "Abgelehnt, nicht repariert — Reparatur ist, wie Smuggling überlebt"],
  "550 5.5.2 nacktes LF — CRLF-Maske 1"),
 ("Reverse-Alias HMAC — Tier 3",
  ["HMAC-SHA256(Demo-Schlüssel, \"reverse-alias:kestrel4827@u.routmail.eu\")",
   "Der Alias wird abgeleitet, nicht als zweite Identität gespeichert; Widerruf lässt den Handle unberührt",
   "Demo-Schlüssel ist absichtlich öffentlich: Jeder kann diesen exakten Wert nachrechnen"],
  "250 Alias abgeleitet — HMAC " + ALIAS_HMAC)],
}

CSS = """/* ROUT // MAIL archive design. Self-hosted WOFF2 subsets (Noto Serif/Sans,
   DejaVu Sans Mono) with honest system fallbacks. 0px radius, 1px grid. */
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:swap}
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-italic-400.woff2) format('woff2');font-weight:400;font-style:italic;font-display:swap}
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-600.woff2) format('woff2');font-weight:600;font-style:normal;font-display:swap}
@font-face{font-family:'Noto Sans';src:url(fonts/noto-sans-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:swap}
@font-face{font-family:'Noto Sans';src:url(fonts/noto-sans-700.woff2) format('woff2');font-weight:700;font-style:normal;font-display:swap}
@font-face{font-family:'DejaVu Sans Mono';src:url(fonts/dejavu-mono-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:swap}
@font-face{font-family:'DejaVu Sans Mono';src:url(fonts/dejavu-mono-700.woff2) format('woff2');font-weight:700;font-style:normal;font-display:swap}
:root{--bg:#F2EFE9;--fg:#121314;--muted:#5E5B54;--accent:#B3261E;--raised:#FCFBF8;--grid:#D8D3C8;--stamp:#1B365D;color-scheme:light}
*{border-radius:0;box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font-family:'Noto Sans',system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums slashed-zero;line-height:1.55}
header,main,footer{max-width:1120px;margin:0 auto;padding:24px}
header{border-bottom:1px solid var(--grid);display:flex;gap:16px;align-items:center;flex-wrap:wrap}
footer{border-top:1px solid var(--grid);font-size:13px;color:var(--muted)}
h1,h2{font-family:'Noto Serif',Georgia,'Times New Roman',Times,serif;font-weight:600;letter-spacing:-0.025em;line-height:1.06;margin:16px 0}
h1{font-size:clamp(36px,6vw,64px);max-width:16ch}
h2{font-size:clamp(24px,3.4vw,34px)}
h1 em,h2 em{font-style:italic;font-weight:400;color:var(--accent)}
.lead{font-size:18px;max-width:62ch}
p,li{max-width:72ch}li{margin:8px 0}
nav{display:flex;flex-wrap:wrap;gap:4px 16px}nav a{padding:6px 0}
a{color:var(--accent)}
.brand{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:var(--fg)}
.wordmark{font-family:'Noto Serif',Georgia,serif;font-size:24px;font-weight:600;letter-spacing:-0.025em}
.wordmark .mail{color:var(--accent)}.wordmark .eu{color:var(--muted)}
.langs a{margin-right:8px;text-transform:uppercase;font-size:13px}
.theme{margin-left:auto;font-size:13px;min-height:44px;display:inline-flex;align-items:center;gap:8px;cursor:pointer}
.idx{font-family:'DejaVu Sans Mono',ui-monospace,'SF Mono',Menlo,Consolas,monospace;font-weight:700;font-size:13px;letter-spacing:.08em;color:var(--accent)}
section{border-top:1px solid var(--grid);padding:20px 0 8px;margin-top:20px}
.mono,code,.addr{font-family:'DejaVu Sans Mono',ui-monospace,'SF Mono',Menlo,Consolas,monospace;font-variant-numeric:tabular-nums slashed-zero;overflow-wrap:anywhere}
.addr{font-size:clamp(17px,2.6vw,24px);font-weight:700}
.hero{display:grid;gap:0;margin:28px 0}
.card{background:var(--raised);border:1px solid var(--grid);padding:22px;position:relative;max-width:760px}
.card.tier2{margin-left:min(72px,8vw);margin-top:-1px}
.card .idx{color:var(--muted)}
.stamp{position:absolute;top:14px;right:14px;width:104px;height:104px;border:2px solid var(--stamp);border-radius:50%;color:var(--stamp);display:flex;align-items:center;justify-content:center;text-align:center;font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:11px;font-weight:700;letter-spacing:.14em;line-height:1.5;transform:rotate(-8deg);padding:10px}
.card.tier1{padding-right:136px}
.tier34{max-width:760px;margin-left:min(72px,8vw);border-left:1px solid var(--grid);padding:10px 0 0 22px;color:var(--muted)}
table{border-collapse:collapse;width:100%;margin:14px 0;font-size:15px}
th,td{border:1px solid var(--grid);padding:9px 12px;text-align:left;vertical-align:top}
th{font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:12px;letter-spacing:.08em;text-transform:uppercase;background:var(--raised)}
.tablewrap{overflow-x:auto}
textarea,input{width:100%;background:var(--raised);color:var(--fg);border:1px solid var(--grid);padding:9px;font:inherit}
button{min-height:44px;padding:8px 16px;background:var(--raised);color:var(--fg);border:1px solid var(--grid);font:inherit;cursor:pointer;text-align:left}
button[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);font-weight:700}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.scenarios{display:grid;gap:0;margin:18px 0}
.scenario{border:1px solid var(--grid);background:var(--raised);padding:18px 22px;margin-top:-1px}
.scenario h3{font-family:'Noto Serif',Georgia,serif;letter-spacing:-0.025em;line-height:1.06;margin:6px 0 10px;font-size:21px}
.scenario ol{margin:8px 0;padding-left:22px}
.verdict{font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-weight:700;overflow-wrap:anywhere}
.verdict.pass{color:var(--stamp)}.verdict.fail{color:var(--accent)}
.scen-btns{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}
.ledger{border:1px solid var(--grid);background:var(--raised);padding:18px 22px;margin:18px 0}
.ledger .view-device{display:none}
.ledger:has(#ledger-toggle:checked) .view-device{display:block}
.ledger:has(#ledger-toggle:checked) .view-server{display:none}
.ledger pre{white-space:pre-wrap;overflow-wrap:anywhere;font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:13px;border:1px solid var(--grid);padding:12px;background:var(--bg)}
.ledger label{min-height:44px;display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-weight:700}
@media(max-width:560px){header,main,footer{padding:18px}.card.tier1{padding-right:22px;padding-top:118px}.stamp{top:12px;right:auto;left:22px}.card.tier2,.tier34{margin-left:0}}
@media(prefers-color-scheme:dark){:root{--bg:#0B0C0D;--fg:#F2EFE9;--muted:#B8B2A6;--accent:#E04F45;--raised:#121314;--grid:#23262A;--stamp:#8FB0E8;color-scheme:dark}header img{filter:invert(1)}}
/* zero-JS dark toggle: checkbox + :has() forces dark over light preference */
:root:has(#theme-toggle:checked){--bg:#0B0C0D;--fg:#F2EFE9;--muted:#B8B2A6;--accent:#E04F45;--raised:#121314;--grid:#23262A;--stamp:#8FB0E8;color-scheme:dark}
:root:has(#theme-toggle:checked) header img{filter:invert(1)}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
@media(forced-colors:active){*{forced-color-adjust:auto}a{color:LinkText}button,textarea,input,.card,.scenario,.ledger{border:1px solid ButtonText}.stamp{border-color:ButtonText;color:ButtonText}:focus-visible{outline:3px solid Highlight}}
@media print{header nav,.theme,.langs,.scen-btns{display:none}body{background:#fff;color:#000}header,main,footer{max-width:none;padding:0 0 16px}a{color:#000;text-decoration:none}a[href^="http"]::after{content:" (" attr(href) ")"}.card,.scenario,.ledger{background:#fff}section{break-inside:avoid}}
"""

JS = """"use strict";
// Inspector progressive enhancement. Same-origin WASM only (SRI-checked fetch);
// no data leaves the device. Policy verdicts, CRLF mask, PADME bucket and the
// reverse-alias HMAC are computed by the Rust kernel; this file only renders.
const L={en:{clean:"No CRLF smuggling shape found (mask 0).",bits:{1:"bare LF",2:"bare CR",4:"folded header line (obs-fold)",8:"NUL/control byte",16:"header line without colon",32:"line over 998 octets"},fail:"WebAssembly unavailable — the printed verdicts below still apply.",bucket:"PADME bucket",live:"WASM verdict",reasons:{0:"accepted",1:"pinning mismatch",2:"default-deny",3:"bare-LF smuggling 5.5.2",4:"reverse-alias derived"},match:"matches the printed HMAC"},
nl:{clean:"Geen CRLF-smuggling-vorm gevonden (mask 0).",bits:{1:"kale LF",2:"kale CR",4:"gevouwen headerregel (obs-fold)",8:"NUL/controlebyte",16:"headerregel zonder dubbele punt",32:"regel langer dan 998 bytes"},fail:"WebAssembly niet beschikbaar — de gedrukte verdicts hieronder gelden nog.",bucket:"PADME-bucket",live:"WASM-verdict",reasons:{0:"geaccepteerd",1:"pinning-mismatch",2:"default-deny",3:"kale-LF-smuggling 5.5.2",4:"reverse-alias afgeleid"},match:"komt overeen met de gedrukte HMAC"},
fr:{clean:"Aucune forme de contrebande CRLF trouvée (masque 0).",bits:{1:"LF seul",2:"CR seul",4:"ligne d'en-tête pliée (obs-fold)",8:"octet NUL/de contrôle",16:"ligne d'en-tête sans deux-points",32:"ligne de plus de 998 octets"},fail:"WebAssembly indisponible — les verdicts imprimés ci-dessous s'appliquent encore.",bucket:"bucket PADME",live:"Verdict WASM",reasons:{0:"accepté",1:"pinning incompatible",2:"default-deny",3:"contrebande LF seul 5.5.2",4:"alias inverse dérivé"},match:"correspond au HMAC imprimé"},
de:{clean:"Keine CRLF-Smuggling-Form gefunden (Maske 0).",bits:{1:"nacktes LF",2:"nacktes CR",4:"gefaltete Header-Zeile (obs-fold)",8:"NUL-/Steuerbyte",16:"Header-Zeile ohne Doppelpunkt",32:"Zeile über 998 Oktetts"},fail:"WebAssembly nicht verfügbar — die gedruckten Urteile unten gelten weiterhin.",bucket:"PADME-Bucket",live:"WASM-Urteil",reasons:{0:"akzeptiert",1:"Pinning-Mismatch",2:"Default-Deny",3:"Nacktes-LF-Smuggling 5.5.2",4:"Reverse-Alias abgeleitet"},match:"stimmt mit dem gedruckten HMAC überein"}};
const t=L[document.documentElement.lang]||L.en;
let ex=null;
async function load(){if(ex)return ex;
 const src=document.currentScript?document.currentScript.src:location.href;
 const wasmUrl=new URL("inspector.wasm",src);
 const r=await fetch(wasmUrl,{integrity:"__WASM_SRI__"});if(!r.ok)throw new Error(r.status);
 const {instance}=await WebAssembly.instantiate(await r.arrayBuffer(),{});
 ex=instance.exports;return ex;}
function aliasHex(x){const n=x.reverse_alias_hmac();
 return new TextDecoder().decode(new Uint8Array(x.memory.buffer,x.out_ptr(),n));}
document.querySelectorAll("[data-scenario]").forEach(btn=>{
 btn.addEventListener("click",async()=>{
  document.querySelectorAll("[data-scenario]").forEach(b=>b.setAttribute("aria-pressed",String(b===btn)));
  const out=document.getElementById("scenario-result");out.textContent="…";
  try{const x=await load();const id=Number(btn.dataset.scenario);
   const packed=x.scenario_eval(id);
   const smtp=packed&0xffff,reason=(packed>>16)&0xff,mask=(packed>>24)&0xff;
   let msg=t.live+": "+smtp+" · "+(t.reasons[reason]||reason)+" · CRLF mask "+mask;
   if(id===4){const hex=aliasHex(x);msg+=" · HMAC "+hex+" ("+t.match+": "+String(hex==="__ALIAS_HMAC__")+")";}
   out.textContent=msg;
   out.className="verdict "+(smtp===250?"pass":"fail");
  }catch(e){out.textContent=t.fail;}});});
const ledgerLen=document.getElementById("ledger-ciphertext-len");
if(ledgerLen){load().then(x=>{
 ledgerLen.textContent=String(x.ledger_ciphertext_len(Number(ledgerLen.dataset.plaintext)));
}).catch(()=>{});}
document.getElementById("check").addEventListener("click",async()=>{
 const out=document.getElementById("result");out.textContent="…";
 try{const x=await load();
  const bytes=new TextEncoder().encode(document.getElementById("headers").value);
  const n=Math.min(bytes.length,x.buf_cap());
  new Uint8Array(x.memory.buffer).set(bytes.subarray(0,n),x.buf_ptr());
  const mask=x.check_crlf(n);
  const size=parseInt(document.getElementById("size").value,10)||bytes.length;
  const found=Object.keys(t.bits).filter(b=>mask&Number(b)).map(b=>t.bits[b]);
  out.textContent=(mask===0?t.clean:"mask "+mask+": "+found.join(", "))+" · "+t.bucket+"("+size+") = "+x.padme_bucket(size);
 }catch(e){out.textContent=t.fail;}});
"""

def sri(b): return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode()
def sha(b): return hashlib.sha256(b).hexdigest()

def sections_html(sections):
    out = []
    for i, (title, paras, table, bullets) in enumerate(sections, 1):
        out.append(f'<section><span class="idx">{i:02d}//</span><h2>{esc(title)}</h2>')
        out += [f"<p>{esc(p)}</p>" for p in paras]
        if bullets:
            out.append("<ul>" + "".join(f"<li>{esc(b)}</li>" for b in bullets) + "</ul>")
        if table:
            heads, rows = table
            out.append('<div class="tablewrap"><table><thead><tr>'
                       + "".join(f"<th>{esc(h)}</th>" for h in heads) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(
                           f'<td class="mono">{esc(c)}</td>' if any(k in c for k in ("@", "RFC", ".eu", ".be", "HMAC")) else f"<td>{esc(c)}</td>"
                           for c in row) + "</tr>" for row in rows)
                       + "</tbody></table></div>")
        out.append("</section>")
    return "".join(out)

def h1_html(text, em):
    if em and em in text:
        a, b = text.split(em, 1)
        return f"<h1>{esc(a)}<em>{esc(em)}</em>{esc(b)}</h1>"
    return f"<h1>{esc(text)}</h1>"

def page(lang, name, title, desc, body, css_sri, js_sri=None):
    c = C[lang]; p = prefix(lang); rel = "../" if p else ""
    canon = url(lang, name)
    hreflang = "".join(f'<link rel="alternate" hreflang="{l}" href="{url(l,name)}">' for l in LANGS)
    hreflang += f'<link rel="alternate" hreflang="x-default" href="{url("en",name)}">'
    ld = {"@context":"https://schema.org","@type":"WebPage","@id":canon+"#page","name":title,
          "description":desc,"url":canon,"inLanguage":lang,
          "isPartOf":{"@type":"WebSite","@id":"https://routmail.eu/#website","name":"ROUT // MAIL","url":"https://routmail.eu/"},
          "publisher":{"@type":"Organization","@id":"https://rout.be/#org","name":"ROUT"}}
    nav = "".join(f'<a href="{rel}{p}{"" if n=="index" else n+".html"}"'
                  f'{" aria-current=\"page\"" if n==name else ""}>{c[k]}</a>' for n,k in
                  [("index","home"),("architecture","arch"),("security","sec"),
                   ("inspector","inspector"),("legal","legal"),("privacy","privacy")])
    langs = "".join(f'<a href="{rel}{prefix(l)}{"" if name=="index" else name+".html"}" hreflang="{l}" lang="{l}"'
                    f'{" aria-current=\"true\"" if l==lang else ""}>{l}</a>' for l in LANGS)
    script = f'<script src="{rel}assets/inspector.js" integrity="{js_sri}" defer></script>' if js_sri else ""
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{canon}">
{hreflang}
<meta property="og:type" content="website">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{canon}">
<meta property="og:image" content="https://routmail.eu/assets/og-1200x630.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="{rel}favicon.ico" sizes="32x32">
<link rel="icon" href="{rel}assets/icon-192.png" type="image/png" sizes="192x192">
<link rel="apple-touch-icon" href="{rel}assets/apple-touch-icon.png">
<link rel="manifest" href="{rel}manifest.webmanifest">
<link rel="preload" href="{rel}assets/fonts/noto-serif-600.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{rel}assets/fonts/noto-sans-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{rel}assets/site.css" integrity="{css_sri}">
<script type="application/ld+json">{json.dumps(ld,ensure_ascii=False)}</script>
{script}
</head>
<body>
<header><a class="brand" href="{rel}{p}"><img src="{rel}assets/rout-logo.svg" alt="" width="32" height="32"><span class="wordmark">rout<span class="mail">mail</span><span class="eu">.eu</span></span></a>
<nav>{nav}</nav>
<span class="langs" aria-label="Language">{langs}</span>
<label class="theme"><input type="checkbox" id="theme-toggle"> {c['dark']}</label>
</header>
<main>
{body}
</main>
<footer>ROUT / Delplanche · {c['js']}</footer>
</body>
</html>
"""

def render_images(dist):
    """OG 1200x630 + favicons via PIL; rabbit rasterised from existing BIMI SVG by headless Chromium."""
    from PIL import Image, ImageDraw, ImageFont
    rabbit = None
    chrome = pathlib.Path.home() / ".cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell"
    if chrome.exists():
        tmp = dist / "assets" / "_rabbit.png"
        wrap = dist / "assets" / "_rabbit.html"
        wrap.write_text('<body style="margin:0"><img src="bimi.svg" width="1024" height="1024"></body>')
        subprocess.run([str(chrome),"--no-sandbox","--disable-gpu","--hide-scrollbars",
                        "--window-size=1024,1024",f"--screenshot={tmp}",wrap.as_uri()],
                       capture_output=True, timeout=60)
        wrap.unlink(missing_ok=True)
        if tmp.exists():
            rabbit = Image.open(tmp).convert("RGB"); tmp.unlink()
    if rabbit is None:  # honest fallback: accent square, no fake rabbit
        rabbit = Image.new("RGB",(1024,1024),(242,239,233))
        d=ImageDraw.Draw(rabbit); d.rectangle([362,362,662,662],fill=(179,38,30))
    serif = "/usr/share/fonts/truetype/noto/NotoSerif-SemiBold.ttf"
    serif_i = "/usr/share/fonts/truetype/noto/NotoSerif-Italic.ttf"
    sans = "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"
    mono = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
    # Normalise rabbit raster: paper-white -> OG paper, drop BIMI red square.
    px = rabbit.load()
    for yy in range(rabbit.height):
        for xx in range(rabbit.width):
            r,g,b = px[xx,yy]
            if r>235 and g>230 and b>220: px[xx,yy]=(242,239,233)
            elif r>140 and g<90 and b<90: px[xx,yy]=(242,239,233)
    og = Image.new("RGB",(1200,630),(242,239,233)); d = ImageDraw.Draw(og)
    d.rectangle([0,0,1199,629],outline=(216,211,200),width=2)
    og.paste(rabbit.resize((420,420)),(720,60))
    d.rectangle([0,622,1200,630],fill=(179,38,30))
    # wordmark: rout ink / mail seal-red / .eu stone
    x = 64; f = ImageFont.truetype(serif,44)
    for text,col in [("rout",(18,19,20)),("mail",(179,38,30)),(".eu",(94,91,84))]:
        d.text((x,56),text,font=f,fill=col); x += d.textlength(text,font=f)
    d.multiline_text((64,150),"Mail with a\nhandle that",font=ImageFont.truetype(serif,62),fill=(18,19,20),spacing=6)
    d.text((64,292),"stays yours",font=ImageFont.truetype(serif_i,62),fill=(179,38,30))
    # archive card + Prussian stamp
    d.rectangle([64,420,640,540],fill=(252,251,248),outline=(216,211,200),width=2)
    d.text((88,442),"01// TIER 1",font=ImageFont.truetype(mono,20),fill=(94,91,84))
    d.text((88,478),"alex.vermeer@routmail.eu",font=ImageFont.truetype(mono,26),fill=(18,19,20))
    d.ellipse([520,400,640,520],outline=(27,54,93),width=4)
    d.multiline_text((580,438),"ROUT·EU\nVERIFIED",font=ImageFont.truetype(mono,17),fill=(27,54,93),anchor="ma",align="center",spacing=4)
    d.text((64,566),"routmail.eu · ROUT / Delplanche",font=ImageFont.truetype(sans,24),fill=(94,91,84))
    og.save(dist/"assets"/"og-1200x630.png",optimize=True)
    for size,name in [(192,"icon-192.png"),(512,"icon-512.png"),(180,"apple-touch-icon.png")]:
        rabbit.resize((size,size)).save(dist/"assets"/name,optimize=True)
    rabbit.resize((64,64)).save(dist/"favicon.ico",sizes=[(16,16),(32,32),(48,48)])

def inspector_body(lang, wasm_bytes, wasm_sha):
    c = C[lang]
    scen = []
    for i, (title, steps, verdict) in enumerate(SCEN[lang]):
        cls = "pass" if verdict.startswith("250") else "fail"
        scen.append(f'<article class="scenario"><span class="idx">{i+1:02d}//</span><h3>{esc(title)}</h3><ol>'
                    + "".join(f'<li class="mono">{esc(s)}</li>' for s in steps)
                    + f'</ol><p class="verdict {cls}">{esc(verdict)}</p></article>')
    btns = "".join(f'<button type="button" data-scenario="{i}" aria-pressed="false">{i+1:02d}// {esc(SCEN[lang][i][0])}</button>'
                   for i in range(5))
    plain_len = len(LEDGER_PLAINTEXT.encode())
    # PADME(74) = 80, computed by the same formula the kernel implements.
    cipher = "9f2c41aa07b3d5e81c6a04f7b29d3e55aa10c84d6f3b927e01c5a8d4f6b3e20719"
    return (h1_html(c["insp_h"], c["insp_em"]) + f"<p class=\"lead\">{esc(c['insp_b'])}</p>"
        f'<p class="mono">inspector.wasm · {wasm_bytes} B · sha256 {wasm_sha[:16]}… · 0 imports · '
        f'check_crlf / padme_bucket / scenario_eval / reverse_alias_hmac / ledger_ciphertext_len</p>'
        f"<section><span class=\"idx\">01//</span><h2>{esc(c['scen_h'])}</h2><p>{esc(c['scen_note'])}</p>"
        f'<div class="scen-btns">{btns}</div>'
        f'<p id="scenario-result" class="verdict" role="status" aria-live="polite"></p>'
        f'<div class="scenarios">{"".join(scen)}</div></section>'
        f"<section><span class=\"idx\">02//</span><h2>{esc(c['ledger_h'])}</h2><p>{esc(c['ledger_b'])}</p>"
        f'<div class="ledger"><label><input type="checkbox" id="ledger-toggle"> {esc(c["ledger_device"])}</label>'
        f'<div class="view-server"><p class="idx">{esc(c["ledger_server"])}</p>'
        f'<pre>{cipher}\nPADME bucket: <span id="ledger-ciphertext-len" data-plaintext="{plain_len}">80</span> B '
        f'(plaintext {plain_len} B, padded)</pre><p>{esc(c["ledger_srv_note"])}</p></div>'
        f'<div class="view-device"><p class="idx">{esc(c["ledger_device"])}</p>'
        f'<pre>{esc(LEDGER_PLAINTEXT)}</pre><p>{esc(c["ledger_dev_note"])}</p></div></div></section>'
        f"<section><span class=\"idx\">03//</span><h2>CRLF &amp; PADME</h2>"
        f"<p><label>{esc(c['insp_label'])}<textarea id=\"headers\" rows=\"8\">Subject: hello\r\nFrom: alex.vermeer@routmail.eu\r\n\r\n</textarea></label></p>"
        f"<p><label>{esc(c['insp_padme'])}<input id=\"size\" type=\"number\" min=\"0\" value=\"100\"></label></p>"
        f"<p><button type=\"button\" id=\"check\">{esc(c['insp_btn'])}</button></p>"
        "<p id=\"result\" role=\"status\" aria-live=\"polite\"></p>"
        "<ul><li><code>Subject: x\\r\\n\\r\\n</code> → mask 0</li>"
        "<li><code>Subject: x\\n\\n</code> → mask 1 (bare LF)</li>"
        "<li><code>Subject: x\\r\\n folded\\r\\n\\r\\n</code> → mask 4 (obs-fold)</li>"
        "<li>PADME(100) = 112 · PADME(1025) = 1152</li></ul></section>")

def build(dist):
    if dist.exists(): shutil.rmtree(dist)
    (dist/"assets"/"fonts").mkdir(parents=True); (dist/".well-known").mkdir()
    for l in LANGS[1:]: (dist/l).mkdir()
    # wasm first: JS embeds its SRI, pages embed its size/hash
    wasm_src = ROOT/"wasm"/"target"/"wasm32-unknown-unknown"/"release"/"routmail_inspector.wasm"
    cargo = pathlib.Path.home()/".cargo"/"bin"/"cargo"
    subprocess.run([str(cargo),"build","--release","--target","wasm32-unknown-unknown"],
                   cwd=ROOT/"wasm",check=True,capture_output=True)
    wasm = wasm_src.read_bytes()
    (dist/"assets"/"inspector.wasm").write_bytes(wasm)
    css = CSS.encode()
    js = JS.replace("__WASM_SRI__", sri(wasm)).replace("__ALIAS_HMAC__", ALIAS_HMAC).encode()
    (dist/"assets"/"site.css").write_bytes(css)
    (dist/"assets"/"inspector.js").write_bytes(js)
    font_hashes = {}
    for f in sorted((ROOT/"fonts").glob("*.woff2")):
        data = f.read_bytes(); (dist/"assets"/"fonts"/f.name).write_bytes(data)
        font_hashes[f.name] = sha(data)
    (dist/"assets"/"fonts"/"LICENSE.txt").write_text(
        "Self-hosted WOFF2 subsets, generated once from locally installed fonts and\n"
        "pinned by SHA-256 in provenance.json.\n"
        "Noto Serif / Noto Sans: SIL Open Font License 1.1 (Google Noto).\n"
        "DejaVu Sans Mono: DejaVu license (permissive, public-domain-like).\n"
        "Subsets cover Latin, Latin-1 and Latin Extended-A plus punctuation.\n")
    for src,name in [("bimi.svg","bimi.svg"),("rout-logo.svg","rout-logo.svg")]:
        shutil.copyfile(BASE_SRC/src, dist/"assets"/name)
    render_images(dist)
    css_sri, js_sri, wasm_sri = sri(css), sri(js), sri(wasm)
    for lang in LANGS:
        c = C[lang]; p = prefix(lang)
        home = (f"<span class=\"idx\">00// ROUT // MAIL</span>"
                f"<h1>{esc(c['h1a'])}<em>{esc(c['h1em'])}</em>{esc(c['h1b'])}</h1>"
                f"<p class=\"lead\">{esc(c['lead'])}</p>"
                f'<div class="hero"><div class="card tier1"><span class="idx">01// {esc(c["tier1"])}</span>'
                f'<p class="addr">alex.vermeer@routmail.eu</p><p>{esc(c["tier1n"])}</p>'
                f'<span class="stamp" aria-hidden="true">ROUT·EU<br>VERIFIED</span></div>'
                f'<div class="card tier2"><span class="idx">02// {esc(c["tier2"])}</span>'
                f'<p class="addr">kestrel4827@u.routmail.eu</p><p>{esc(c["tier2n"])}</p></div>'
                f'<p class="tier34">{esc(c["tier34"])}</p></div>'
                "<ul>" + "".join(f"<li>{esc(b)}</li>" for b in c["bullets"]) + "</ul>"
                f"<p><a href=\"{p}architecture.html\">{esc(c['explore'])}</a> · "
                f"<a href=\"{p}security.html\">{esc(c['explore2'])}</a></p>"
                f"<p><a href=\"https://rout.be/auth/sign-in\">{esc(c['signup'])}</a></p><p>{esc(c['status'])}</p>")
        ah, aem, alead, asec = ARCH[lang]
        sh, sem, slead, ssec = SEC[lang]
        pages = {"index":(c["title"],c["desc"],home,None),
                 "architecture":(f"{c['arch']} — ROUT // MAIL",alead,
                    h1_html(ah,aem)+f'<p class="lead">{esc(alead)}</p>'+sections_html(asec),None),
                 "security":(f"{c['sec']} — ROUT // MAIL",slead,
                    h1_html(sh,sem)+f'<p class="lead">{esc(slead)}</p>'+sections_html(ssec),None),
                 "legal":(f"{c['legal_h']} — ROUT // MAIL",c["desc"],
                          f"<h1>{esc(c['legal_h'])}</h1>"+"".join(f"<p>{esc(x)}</p>" for x in c["legal_b"]),None),
                 "privacy":(f"{c['priv_h']} — ROUT // MAIL",c["desc"],
                            f"<h1>{esc(c['priv_h'])}</h1>"+"".join(f"<p>{esc(x)}</p>" for x in c["priv_b"]),None),
                 "inspector":(f"{c['insp_h']} — ROUT // MAIL",c["desc"],
                    inspector_body(lang, len(wasm), sha(wasm)), js_sri),
                 "404":(f"404 {c['e404_h']} — ROUT // MAIL",c["e404_b"],
                        f"<span class=\"idx\">404//</span><h1>404 — {esc(c['e404_h'])}</h1><p>{esc(c['e404_b'])}</p>",None),
                 "50x":(f"50x {c['e50x_h']} — ROUT // MAIL",c["e50x_b"],
                        f"<span class=\"idx\">50x//</span><h1>50x — {esc(c['e50x_h'])}</h1><p>{esc(c['e50x_b'])}</p>",None)}
        for name,(title,desc,body,jsi) in pages.items():
            fn = "index.html" if name=="index" else name+".html"
            (dist/p/fn).write_text(page(lang,name,title,desc,body,css_sri,jsi),encoding="utf-8")
    # tokens: corrected post-dark (was #6B94D6 = 6.37:1 on obsidian, below 7:1 house bar; #8FB0E8 = 8.9:1)
    tokens = json.loads(TOKENS_SRC.read_text())
    tokens["color"]["obsidian"]["post"] = {"role":"ROUT // POST accent, dark (corrected from #6B94D6, 6.37:1)","value":"#8FB0E8"}
    tokens["contrastPairs"].append({"bg":"#0B0C0D","fg":"#8FB0E8","minRatio":7.0,"use":"post-dark on obsidian (corrected)"})
    tokens["routmail"] = {"ink":"#121314","paper":"#F2EFE9","sealRedLight":"#B3261E","sealRedDark":"#E04F45",
                          "stone":"#5E5B54","gridLight":"#D8D3C8","gridDark":"#23262A","stampPrussian":"#1B365D",
                          "radius":"0px","fonts":"self-hosted WOFF2 subsets: Noto Serif/Sans, DejaVu Sans Mono"}
    (dist/"assets"/"design-tokens.json").write_text(json.dumps(tokens,indent=2,sort_keys=True)+"\n")
    (dist/".well-known"/"security.txt").write_text(
        "Contact: mailto:hallo@rout.be\nExpires: 2027-06-30T00:00:00.000Z\n"
        "Preferred-Languages: en, nl, fr, de\nCanonical: https://routmail.eu/.well-known/security.txt\n"
        "Policy: https://routmail.eu/security.html\n")
    status = {"site":"routmail.eu","attribution":"ROUT / Delplanche","status":"pre-launch-not-deployed",
      "artifact_signing":"pre-fase0-unsigned","cookies":0,"external_requests":0,
      "javascript":"inspector page only, progressive enhancement, same-origin WASM",
      "pages":32,"languages":LANGS,
      "wasm":{"bytes":len(wasm),"sha256":sha(wasm),"sri":wasm_sri,"imports":0,
              "functions":["check_crlf","padme_bucket","scenario_eval","reverse_alias_hmac","ledger_ciphertext_len"]},
      "contact":"hallo@rout.be","spec_version":"0.1.0"}
    (dist/"security-status.json").write_text(json.dumps(status,indent=2,sort_keys=True)+"\n")
    (dist/"manifest.webmanifest").write_text(json.dumps(
      {"name":"ROUT // MAIL","short_name":"ROUT MAIL","start_url":"/","display":"standalone",
       "background_color":"#F2EFE9","theme_color":"#B3261E",
       "icons":[{"src":"/assets/icon-192.png","sizes":"192x192","type":"image/png"},
                {"src":"/assets/icon-512.png","sizes":"512x512","type":"image/png"}]},indent=2)+"\n")
    (dist/"robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: https://routmail.eu/sitemap.xml\n")
    urls = [url(l,n) for l in LANGS for n in SITEMAP_PAGES]
    sm = ['<?xml version="1.0" encoding="UTF-8"?>','<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for l in LANGS:
        for n in SITEMAP_PAGES:
            alt = "".join(f'<xhtml:link rel="alternate" hreflang="{x}" href="{url(x,n)}"/>' for x in LANGS)
            alt += f'<xhtml:link rel="alternate" hreflang="x-default" href="{url("en",n)}"/>'
            sm.append(f"<url><loc>{url(l,n)}</loc>{alt}</url>")
    sm.append("</urlset>")
    (dist/"sitemap.xml").write_text("\n".join(sm)+"\n")
    llms = "# ROUT // MAIL\n\n> Mailbox bound to your ROUT handle, European infrastructure. Pre-launch, not deployed yet. Attribution: ROUT / Delplanche.\n\n"
    llms += "\n".join(f"- [{u}]({u})" for u in urls) + "\n- Contact: hallo@rout.be\n- Signup: https://rout.be/auth/sign-in\n"
    (dist/"llms.txt").write_text(llms)
    (dist/"llms-full.txt").write_text(llms + "\n" + "\n\n".join(
        f"## {l}\n{C[l]['lead']}\n" + "\n".join("- "+b for b in C[l]["bullets"])
        + f"\n{ARCH[l][2]}\n{SEC[l][2]}\n{C[l]['js']}" for l in LANGS) + "\n")
    shutil.copyfile(ROOT/"tools"/"verify-live.sh", dist/"verify-live.sh")
    prov = {"attribution":"ROUT / Delplanche","artifact":"routmail.eu static dist","status":"pre-launch-not-deployed",
      "artifact_signing":"pre-fase0-unsigned","source_date_epoch":EPOCH,"pages":32,
      "inputs":{"bimi_svg_sha256":sha((dist/"assets"/"bimi.svg").read_bytes()),
                "rout_logo_svg_sha256":sha((dist/"assets"/"rout-logo.svg").read_bytes()),
                "design_tokens_base":"rout-48h wp2-spec-web spec/tokens/design-tokens.json v0.1.0 + post-dark correction #6B94D6->#8FB0E8 + routmail palette",
                "wasm_sha256":sha(wasm),"fonts_woff2_sha256":font_hashes,
                "fonts_source":"pinned subsets in site/fonts (Noto Serif/Sans OFL, DejaVu Sans Mono)"},
      "sri":{"assets/site.css":css_sri,"assets/inspector.js":js_sri,"assets/inspector.wasm":wasm_sri}}
    (dist/"provenance.json").write_text(json.dumps(prov,indent=2,sort_keys=True)+"\n")
    (dist/"sri.json").write_text(json.dumps(prov["sri"],indent=2,sort_keys=True)+"\n")
    import brotli
    for f in sorted(dist.rglob("*")):
        if f.is_file() and f.suffix in (".html",".css",".js",".json",".txt",".xml",".svg",".webmanifest",".sh"):
            data = f.read_bytes()
            f.with_name(f.name+".gz").write_bytes(gzip.compress(data,9,mtime=0))
            f.with_name(f.name+".br").write_bytes(brotli.compress(data,quality=11))
    lines = []
    for f in sorted(dist.rglob("*")):
        if f.is_file() and f.name != "MANIFEST.sha256":
            lines.append(f"{sha(f.read_bytes())}  {f.relative_to(dist).as_posix()}")
    manifest = "\n".join(lines)+"\n"
    (dist/"MANIFEST.sha256").write_text(manifest)
    return manifest

def tar_zst(dist, out):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for f in sorted(dist.rglob("*")):
            if f.is_file():
                data = f.read_bytes(); info = tarfile.TarInfo(f.relative_to(dist.parent).as_posix())
                info.size=len(data); info.mtime=EPOCH; info.uid=info.gid=0; info.uname=info.gname=""
                info.mode=0o755 if f.suffix==".sh" else 0o644
                tf.addfile(info, io.BytesIO(data))
    p = subprocess.run(["zstd","-19","--no-check","-q","-c"],input=buf.getvalue(),capture_output=True)
    if p.returncode != 0: raise SystemExit("zstd failed: "+p.stderr.decode())
    out.write_bytes(p.stdout)
    return sha(p.stdout)

if __name__ == "__main__":
    m1 = build(DIST)
    tmp = ROOT/"dist"/"_build2"
    m2 = build(tmp)
    assert m1 == m2, "double-build MANIFEST mismatch"
    shutil.rmtree(tmp)
    tar_sha = tar_zst(DIST, ROOT/"dist"/"routmail-eu.tar.zst")
    files = [f for f in DIST.rglob("*") if f.is_file()]
    print(json.dumps({"double_build_manifest_identical":True,
      "manifest_sha256":sha(m1.encode()),"manifest_entries":m1.count("\n"),
      "files":len(files),"dist_bytes":sum(f.stat().st_size for f in files),
      "tar_zst_bytes":(ROOT/"dist"/"routmail-eu.tar.zst").stat().st_size,"tar_zst_sha256":tar_sha},indent=2))
