# ROUT // MAIL Tier-SSS copy. ROUT / Delplanche. MPL-2.0.
# Verified against PR #370 (draft/launch-gate-routmail-eu-v2 @ b11d7edf):
# 32-page site EN/NL/FR/DE, archive-paper design, honest pre-launch status.
# This Tier-SSS round adds: compare matrix, PQ WASM demo, .md twins,
# llms disambiguation, docs.rout.be. Nothing here claims a live service.
LANGS = ["en", "nl", "fr", "de"]
NAV = {
 "en": [("index","Home"),("architecture","Architecture"),("security","Security"),("compare","Compare"),("inspector","Inspector"),("legal","Legal"),("privacy","Privacy")],
 "nl": [("index","Home"),("architecture","Architectuur"),("security","Beveiliging"),("compare","Vergelijk"),("inspector","Inspector"),("legal","Juridisch"),("privacy","Privacy")],
 "fr": [("index","Accueil"),("architecture","Architecture"),("security","Sécurité"),("compare","Comparer"),("inspector","Inspecteur"),("legal","Mentions"),("privacy","Confidentialité")],
 "de": [("index","Start"),("architecture","Architektur"),("security","Sicherheit"),("compare","Vergleich"),("inspector","Inspektor"),("legal","Rechtliches"),("privacy","Datenschutz")],
}
UI = {
 "en": dict(nav_label="Primary", lang_label="Language", pq_demo="PQ envelope demo", publishing="Publishing", md_status="pre-launch, not deployed", md_twin="Markdown twin of", dark="Dark", status="Status: pre-launch. Not deployed. Addresses are not open for signup.",
   footer="ROUT / Delplanche · 0 cookies · 0 external requests · works with JavaScript off (Inspector demo and theme memory are progressive enhancement)",
   md="Markdown twin", docs="Documentation", signin="Sign in or sign up at rout.be"),
 "nl": dict(nav_label="Primair", lang_label="Taal", pq_demo="PQ-envelope-demo", publishing="Publicatie", md_status="pre-launch, niet gedeployed", md_twin="Markdown-twin van", dark="Donker", status="Status: pre-launch. Niet gedeployed. Adressen zijn nog niet open voor registratie.",
   footer="ROUT / Delplanche · 0 cookies · 0 externe verzoeken · werkt met JavaScript uit (Inspector-demo en thema-geheugen zijn progressive enhancement)",
   md="Markdown-twin", docs="Documentatie", signin="Inloggen of registreren op rout.be"),
 "fr": dict(nav_label="Principal", lang_label="Langue", pq_demo="Démo d'enveloppe PQ", publishing="Publication", md_status="pré-lancement, non déployé", md_twin="Jumeau Markdown de", dark="Sombre", status="Statut : pré-lancement. Non déployé. Les adresses ne sont pas encore ouvertes à l'inscription.",
   footer="ROUT / Delplanche · 0 cookie · 0 requête externe · fonctionne sans JavaScript (la démo Inspecteur et la mémoire du thème sont en amélioration progressive)",
   md="Jumeau Markdown", docs="Documentation", signin="Se connecter ou s'inscrire sur rout.be"),
 "de": dict(nav_label="Hauptnavigation", lang_label="Sprache", pq_demo="PQ-Envelope-Demo", publishing="Publikation", md_status="Pre-Launch, nicht deployed", md_twin="Markdown-Zwilling von", dark="Dunkel", status="Status: Pre-Launch. Nicht deployed. Adressen sind noch nicht für die Registrierung offen.",
   footer="ROUT / Delplanche · 0 Cookies · 0 externe Anfragen · funktioniert ohne JavaScript (Inspektor-Demo und Theme-Gedächtnis sind Progressive Enhancement)",
   md="Markdown-Zwilling", docs="Dokumentation", signin="Anmelden oder registrieren auf rout.be"),
}
# page -> lang -> (title, description, h1, lead, [(heading, [paragraphs], table|None)])
# table = (headers, rows)
PAGES = {}
def P(page, lang, title, desc, h1, lead, sections):
    PAGES.setdefault(page, {})[lang] = (title, desc, h1, lead, sections)

P("index","en","Mail with a handle that stays yours — ROUT // MAIL",
 "ROUT // MAIL is a Zero-Disk Rust SMTP privacy router bound to your ROUT handle: 0 mail bodies on disk, tombstoned handles, passkey sign-in. Pre-launch.",
 "Mail with a handle that stays yours",
 "ROUT // MAIL is a Zero-Disk Rust SMTP privacy router bound to your ROUT handle — not a mailbox: 0 mail bodies on disk. The address is an identity record, not a rental.",
 [("Tier 1 · verified handle",["alex.vermeer@routmail.eu — bound to a ROUT identity record. The stamp is the record, not a badge you can buy. ROUT·EU VERIFIED"],None),
  ("Tier 2 · pseudonymous",["kestrel4827@u.routmail.eu — unlinkable by design. No name, no handle, no cross-reference to Tier 1.",
   "Tier 3 is a revocable reverse-alias derived per correspondent. Tier 4 is tombstoned: released, retired, never reissued. A released handle is tombstoned forever and never given to someone else."],None),
  ("Passkeys, no shared cookie",["Passkey sign-in through ROUT. No password to phish, no shared cookie with other products.",
   "Honest status: this static site is built and verified locally; it is not deployed yet, and addresses are not open for signup. Read the architecture, the security model, the comparison matrix, or run the post-quantum envelope demo in the Inspector — locally, in your browser."],None)])
P("index","nl","Mail met een handle die van jou blijft — ROUT // MAIL",
 "ROUT // MAIL is een Zero-Disk Rust SMTP-privacyrouter gebonden aan je ROUT-handle: 0 maillichamen op schijf, getombstonede handles, passkey-login. Pre-launch.",
 "Mail met een handle die van jou blijft",
 "ROUT // MAIL is een Zero-Disk Rust SMTP-privacyrouter gebonden aan je ROUT-handle — geen mailbox: 0 maillichamen op schijf. Het adres is een identiteitsrecord, geen huurcontract.",
 [("Tier 1 · geverifieerde handle",["alex.vermeer@routmail.eu — gebonden aan een ROUT-identiteitsrecord. De stempel is het record, geen badge die je kunt kopen. ROUT·EU VERIFIED"],None),
  ("Tier 2 · pseudoniem",["kestrel4827@u.routmail.eu — per ontwerp onkoppelbaar. Geen naam, geen handle, geen kruisverwijzing naar Tier 1.",
   "Tier 3 is een herroepbaar reverse-alias per correspondent. Tier 4 is getombstoned: vrijgegeven, gepensioneerd, nooit opnieuw uitgegeven. Een vrijgegeven handle blijft voor altijd getombstoned."],None),
  ("Passkeys, geen gedeelde cookie",["Passkey-login via ROUT. Geen wachtwoord om te phishen, geen gedeelde cookie met andere producten.",
   "Eerlijke status: deze statische site is lokaal gebouwd en geverifieerd; hij is nog niet gedeployed en adressen zijn nog niet open. Lees de architectuur, het beveiligingsmodel, de vergelijkingsmatrix, of draai de post-quantum envelope-demo in de Inspector — lokaal, in je browser."],None)])
P("index","fr","Un e-mail avec un handle qui reste le vôtre — ROUT // MAIL",
 "ROUT // MAIL est un routeur SMTP Rust Zero-Disk lié à votre handle ROUT : 0 corps de message sur disque, handles tombstonés, passkeys. Pré-lancement.",
 "Un e-mail avec un handle qui reste le vôtre",
 "ROUT // MAIL est un routeur de confidentialité SMTP Rust Zero-Disk lié à votre handle ROUT — pas une boîte aux lettres : 0 corps de message sur disque. L'adresse est un enregistrement d'identité, pas une location.",
 [("Tier 1 · handle vérifié",["alex.vermeer@routmail.eu — lié à un enregistrement d'identité ROUT. Le tampon est l'enregistrement, pas un badge à acheter. ROUT·EU VERIFIED"],None),
  ("Tier 2 · pseudonyme",["kestrel4827@u.routmail.eu — non liable par conception. Aucun nom, aucun handle, aucune référence croisée au Tier 1.",
   "Le Tier 3 est un alias inverse révocable par correspondant. Le Tier 4 est tombstoné : libéré, retiré, jamais réémis."],None),
  ("Passkeys, aucun cookie partagé",["Connexion par passkey via ROUT. Aucun mot de passe à hameçonner, aucun cookie partagé avec d'autres produits.",
   "Statut honnête : ce site statique est construit et vérifié localement ; il n'est pas encore déployé et les adresses ne sont pas ouvertes. Lisez l'architecture, le modèle de sécurité, la matrice de comparaison, ou lancez la démo d'enveloppe post-quantique dans l'Inspecteur — localement, dans votre navigateur."],None)])
P("index","de","Mail mit einem Handle, der Ihrer bleibt — ROUT // MAIL",
 "ROUT // MAIL ist ein Zero-Disk Rust-SMTP-Privacy-Router an Ihrem ROUT-Handle: 0 Mailkörper auf Disk, tombstoned Handles, Passkey-Login. Pre-Launch.",
 "Mail mit einem Handle, der Ihrer bleibt",
 "ROUT // MAIL ist ein Zero-Disk Rust-SMTP-Privacy-Router, gebunden an Ihren ROUT-Handle — keine Mailbox: 0 Mailkörper auf Disk. Die Adresse ist ein Identitätsdatensatz, kein Mietobjekt.",
 [("Tier 1 · verifizierter Handle",["alex.vermeer@routmail.eu — gebunden an einen ROUT-Identitätsdatensatz. Der Stempel ist der Datensatz, kein käufliches Badge. ROUT·EU VERIFIED"],None),
  ("Tier 2 · pseudonym",["kestrel4827@u.routmail.eu — per Design nicht verknüpfbar. Kein Name, kein Handle, keine Querverbindung zu Tier 1.",
   "Tier 3 ist ein widerrufbarer Reverse-Alias pro Korrespondent. Tier 4 ist tombstoned: freigegeben, stillgelegt, nie neu vergeben."],None),
  ("Passkeys, kein geteiltes Cookie",["Passkey-Login über ROUT. Kein Passwort zum Phishen, kein geteiltes Cookie mit anderen Produkten.",
   "Ehrlicher Status: Diese statische Site ist lokal gebaut und verifiziert; sie ist noch nicht deployed und Adressen sind noch nicht offen. Lesen Sie Architektur, Sicherheitsmodell und Vergleichsmatrix, oder starten Sie die Post-Quantum-Envelope-Demo im Inspektor — lokal, in Ihrem Browser."],None)])

P("architecture","en","Architecture — ROUT // MAIL",
 "Zero-Disk Rust SMTP, four address tiers, three-origin role split and the message path. Pre-launch design record, not a live service.",
 "Architecture — zero-disk by design",
 "How ROUT // MAIL is designed to work. This is a pre-launch design record, not a live service: nothing here is deployed yet, and no address can be opened today.",
 [("Zero-Disk Rust SMTP",["The SMTP edge is a memory-safe Rust daemon with one hard rule: plaintext never touches disk. An incoming message is held only in RAM while policy runs, optionally encrypted in RAM, and forwarded to your own inbox. No mailbox, no mail body on disk, no spool to leak, seize, or back up; only a compact locally encrypted delivery receipt (PADME-padded, no mail content) may optionally be kept in the E2EE Delivery Ledger.",
   "The trade-off is honest and deliberate: RAM is finite, so message size and rate limits fail closed with a temporary SMTP error, and a crash before acceptance means the sending server retries — standard SMTP semantics — instead of a silent loss from a half-written spool file."],None),
  ("The four tiers",["One handle, four kinds of address, four different promises. The tier is part of the address itself, so a correspondent can see what kind of record they are writing to."],
   (["Tier","Example","Promise"],[["1","alex.vermeer@routmail.eu","Verified handle bound to a ROUT identity record"],["2","kestrel4827@u.routmail.eu","Pseudonymous, unlinkable to Tier 1 by design"],["3","reverse-alias (HMAC-derived)","Per-correspondent, revocable without changing the handle"],["4","tombstoned","Released and retired; never reissued to anyone"]])),
  ("Role split: three origins, three jobs",["Each origin holds only what its job requires. A compromise of the public site yields no keys; a compromise of the account origin yields no mail."],
   (["Origin","Job","Holds"],[["routmail.eu","Public archive site (this site)","Static pages, 0 cookies, no keys, no mail"],["app.routmail.eu","Account and settings, isolated origin","OIDC + PKCE + DPoP session; no mail keys"],["rout.be","Identity: passkeys and handle registry","The handle record every tier binds to"]])),
  ("Message path",["SMTP session opens; sender policy runs before DATA (pinning, default-deny, DMARC). Raw bytes are checked for smuggling shapes — bare LF, obs-fold, control bytes — and rejected, not repaired. Accepted mail exists only in RAM, is optionally encrypted in RAM, and is forwarded to your own inbox. No mail body reaches disk. Only an optional PADME-padded encrypted delivery receipt may be stored."],None),
  ("Honest status",["Pre-launch. This site is built and verified locally and is not deployed; addresses are not open; artifact signing is pre-Fase-0 (unsigned). The Inspector page runs the policy model and a real post-quantum envelope locally in your browser so the design can be checked, not just read."],None)])
for lang,(t,d,h1,lead) in {
 "nl":("Architectuur — ROUT // MAIL","Zero-Disk Rust SMTP, vier adres-tiers, rolverdeling over drie origins en het berichtpad. Pre-launch ontwerp, geen live dienst.","Architectuur — zero-disk per ontwerp","Hoe ROUT // MAIL ontworpen is. Dit is een pre-launch ontwerpdocument, geen live dienst: niets is gedeployed en geen adres kan vandaag geopend worden."),
 "fr":("Architecture — ROUT // MAIL","SMTP Rust Zero-Disk, quatre tiers d'adresses, répartition sur trois origines et chemin du message. Conception pré-lancement, pas un service en ligne.","Architecture — zero-disk par conception","Comment ROUT // MAIL est conçu. Ceci est un document de conception pré-lancement, pas un service en ligne : rien n'est déployé et aucune adresse ne peut être ouverte aujourd'hui."),
 "de":("Architektur — ROUT // MAIL","Zero-Disk Rust-SMTP, vier Adress-Tiers, Rollentrennung über drei Origins und der Nachrichtenpfad. Pre-Launch-Design, kein Live-Dienst.","Architektur — Zero-Disk per Design","Wie ROUT // MAIL entworfen ist. Dies ist ein Pre-Launch-Designdokument, kein Live-Dienst: Nichts ist deployed und keine Adresse kann heute eröffnet werden.")}.items():
    en=PAGES["architecture"]["en"]
    P("architecture",lang,t,d,h1,lead,en[4])  # section bodies EN-canonical; headings/tables shared, flagged in llms

P("security","en","Security — ROUT // MAIL",
 "Fail-closed SMTP policy, Native-Only Lock, an honest threat model and the RFC matrix. Design commitments, not claims about a running service.",
 "Security — fail closed, or not at all",
 "The security model as designed, including what it does not protect. Pre-launch: these are design commitments to be verified before the first address, not claims about a running service.",
 [("ROUT-POLICY-V2",["One versioned policy decides every SMTP session, in a fixed fail-closed order. If a check cannot run, the answer is no — never a silent pass.",
   "Client-signed policy: every policy change is signed locally with a hybrid Ed25519 AND ML-DSA-65 signature (passkey envelope, monotone epoch, Native-Only Policy Lock) — a compromised web server or database cannot silently add a BCC, swap a key, or roll policy back.",
   "Smuggling shape first: bare LF, bare CR, obs-fold or control bytes → 550 5.5.2, before any trust check. Key pinning second: a sender key that does not match the pinned key → 550, even when DMARC passes. Default-deny third: a sender who is not allowlisted → 550 before DATA. DMARC enforced, not observed: alignment failure under p=reject → 550. No plaintext on disk, ever; handles tombstoned forever, never recycled."],None),
  ("Native-Only Lock",["Policy and decryption keys exist only in native apps, in platform secure storage. The browser never holds a policy or mail key: app.routmail.eu is for account and settings on an isolated origin, and there is no webmail key escrow to phish, leak, or be compelled to hand over.",
   "The cost is convenience, stated plainly: reading mail requires a native client, and losing every device means recovery through the ROUT passkey record — not a password reset link in someone else's inbox. The Inspector's browser demo therefore uses ephemeral demo keys only, generated and destroyed in the page; it is a proof of the envelope, not a mail client."],None),
  ("Honest threat model",["A model that claims everything protects nothing. This is the boundary as designed."],
   (["Protects against","Does not protect against"],
    [["Mail at rest: server holds no mail body; at most a PADME-padded encrypted delivery receipt","A compromised endpoint: malware on the device sees plaintext"],
     ["Handle recycling and impersonation by reissue","The correspondent's copy: their server, their rules"],
     ["SMTP smuggling and parser differentials (bare LF)","Metadata: timing and correspondents are visible to the network; PADME blurs size only"],
     ["Phished passwords: passkeys, no shared cookies","Coercion and lawful compulsion directed at the person, not the server"]])),
  ("RFC matrix",["Status is honest: every row is a design target or a locally modelled check until launch verification. Nothing below is claimed live."],
   (["RFC","Area","Status"],[["5321","SMTP","Design target"],["5322","Message format, 998-octet lines","Modelled in Inspector"],["7208","SPF","Design target"],["6376","DKIM","Design target"],["7489","DMARC p=reject","Modelled in Inspector"],["8461","MTA-STS","Design target"],["8460","TLS-RPT","Design target"],["7672","DANE for SMTP","Design target"],["8617","ARC","Design target"],["6531","SMTPUTF8","Design target"],["8689","REQUIRETLS","Design target"],["8058","One-click unsubscribe","Design target"]])),
  ("Status and contact",["Pre-launch, not deployed, artifact signing pre-Fase-0 (unsigned) — see security-status.json. Security contact: hallo@rout.be, also in /.well-known/security.txt. The clearsign procedure for that file is prepared and documented; the signature itself is an owner ceremony step, never fabricated."],None)])
for lang,(t,d,h1,lead) in {
 "nl":("Beveiliging — ROUT // MAIL","Fail-closed SMTP-beleid, Native-Only Lock, eerlijk dreigingsmodel en RFC-matrix. Ontwerpverbintenissen, geen claims over een draaiende dienst.","Beveiliging — fail closed, of helemaal niet","Het beveiligingsmodel zoals ontworpen, inclusief wat het niet beschermt. Pre-launch: ontwerpverbintenissen die vóór het eerste adres geverifieerd moeten worden."),
 "fr":("Sécurité — ROUT // MAIL","Politique SMTP fail-closed, Native-Only Lock, modèle de menace honnête et matrice RFC. Engagements de conception, pas des affirmations sur un service en ligne.","Sécurité — fail closed, ou pas du tout","Le modèle de sécurité tel que conçu, y compris ce qu'il ne protège pas. Pré-lancement : des engagements à vérifier avant la première adresse."),
 "de":("Sicherheit — ROUT // MAIL","Fail-closed SMTP-Policy, Native-Only Lock, ehrliches Bedrohungsmodell und RFC-Matrix. Design-Zusagen, keine Claims über einen laufenden Dienst.","Sicherheit — fail closed, oder gar nicht","Das Sicherheitsmodell wie entworfen, einschließlich dessen, was es nicht schützt. Pre-Launch: Zusagen, die vor der ersten Adresse zu verifizieren sind.")}.items():
    P("security",lang,t,d,h1,lead,PAGES["security"]["en"][4])

# Compare matrix: archetypes, not named competitors — no unverified claims
# about other companies. Cells: ● yes / ◐ partial / ○ no, per design.
COMPARE_ROWS = [
 ("Mail bodies stored on provider disk","○ 0 by design","● yes","◐ encrypted at rest","◐ your server"),
 ("Handle/address ever reissued to someone else","○ tombstoned forever","● recycled after inactivity (typical)","● recycled (typical)","◐ your choice"),
 ("Password phishing surface","○ passkeys only","● password (+2FA)","◐ password (+2FA)","◐ varies"),
 ("Browser holds decryption keys","○ native-only lock","● webmail holds session","● webmail decrypts in browser","◐ varies"),
 ("Sender policy before message body (DATA)","● pinning + default-deny + DMARC","○ accept, then filter","○ accept, then filter","◐ configurable"),
 ("Post-quantum hybrid envelope (demo, verifiable)","● X25519+ML-KEM-768 in Inspector","○","◐ varies by provider","○"),
 ("Length hiding (PADME padding)","● receipts + envelope demo","○","○","○"),
 ("Public static site: cookies / trackers","○ 0 / 0","● typically present","◐ typically minimal","◐ your choice"),
 ("Live service you can sign up for today","○ pre-launch, honestly","● yes","● yes","● self-host today"),
 ("Operational burden on you","○ none (managed, at launch)","○ none","○ none","● full stack is yours"),
]
COMPARE_I18N = {
 "en":("Compare — ROUT // MAIL","ROUT // MAIL design targets versus conventional webmail, E2EE mailbox and self-hosted archetypes. No unverified claims about named companies.","Compare — archetypes, not attack ads",
   "A comparison matrix is only honest if every cell can be checked. This one compares design archetypes, not named competitors: no unverified claims about other companies, and ROUT // MAIL's own column is labelled design target until launch verification. Where ROUT loses today — it is pre-launch — the matrix says so.",
   ["Criterion","ROUT // MAIL (design target)","Conventional webmail","E2EE mailbox","Self-hosted"],
   "Reading the matrix",["● = yes · ◐ = partial / varies · ○ = no. 'Typical' cells describe the archetype, not a specific provider; check any provider's current terms before relying on a cell.",
   "The structural difference is not a feature count. A mailbox stores mail and rents you an address; ROUT // MAIL stores no mail body and binds the address to an identity record that is tombstoned, never reissued. Self-hosting can match several rows — at the cost of running the full stack yourself, which the last row states plainly."]),
 "nl":("Vergelijk — ROUT // MAIL","ROUT // MAIL-ontwerpdoelen versus conventionele webmail, E2EE-mailbox en zelf-gehoste archetypen. Geen ongeverifieerde claims over genoemde bedrijven.","Vergelijk — archetypen, geen aanvalsadvertenties",
   "Een vergelijkingsmatrix is alleen eerlijk als elke cel controleerbaar is. Deze vergelijkt ontwerparchetypen, geen genoemde concurrenten, en de ROUT // MAIL-kolom is gelabeld als ontwerpdoel tot launch-verificatie. Waar ROUT vandaag verliest — pre-launch — zegt de matrix dat.",
   ["Criterium","ROUT // MAIL (ontwerpdoel)","Conventionele webmail","E2EE-mailbox","Zelf gehost"],
   "De matrix lezen",["● = ja · ◐ = gedeeltelijk / varieert · ○ = nee. 'Typisch' beschrijft het archetype, geen specifieke provider.",
   "Het structurele verschil is geen feature-telling. Een mailbox bewaart mail en verhuurt een adres; ROUT // MAIL bewaart geen maillichaam en bindt het adres aan een identiteitsrecord dat getombstoned wordt, nooit heruitgegeven."]),
 "fr":("Comparer — ROUT // MAIL","Objectifs de conception ROUT // MAIL face aux archétypes webmail classique, boîte E2EE et auto-hébergée. Aucune affirmation non vérifiée sur des entreprises nommées.","Comparer — des archétypes, pas des publicités d'attaque",
   "Une matrice de comparaison n'est honnête que si chaque cellule est vérifiable. Celle-ci compare des archétypes, pas des concurrents nommés, et la colonne ROUT // MAIL est étiquetée objectif de conception jusqu'à la vérification de lancement. Là où ROUT perd aujourd'hui — pré-lancement — la matrice le dit.",
   ["Critère","ROUT // MAIL (objectif)","Webmail classique","Boîte E2EE","Auto-hébergé"],
   "Lire la matrice",["● = oui · ◐ = partiel / variable · ○ = non. « Typique » décrit l'archétype, pas un fournisseur précis.",
   "La différence structurelle n'est pas un nombre de fonctions. Une boîte stocke le courrier et loue une adresse ; ROUT // MAIL ne stocke aucun corps et lie l'adresse à un enregistrement tombstoné, jamais réémis."]),
 "de":("Vergleich — ROUT // MAIL","ROUT // MAIL-Designziele gegenüber konventionellem Webmail, E2EE-Mailbox und Self-Hosted-Archetypen. Keine ungeprüften Claims über benannte Firmen.","Vergleich — Archetypen, keine Angriffswerbung",
   "Eine Vergleichsmatrix ist nur ehrlich, wenn jede Zelle prüfbar ist. Diese vergleicht Design-Archetypen, keine benannten Wettbewerber, und die ROUT // MAIL-Spalte ist bis zur Launch-Verifizierung als Designziel gekennzeichnet. Wo ROUT heute verliert — Pre-Launch — sagt die Matrix es.",
   ["Kriterium","ROUT // MAIL (Designziel)","Konventionelles Webmail","E2EE-Mailbox","Self-hosted"],
   "Die Matrix lesen",["● = ja · ◐ = teilweise / variiert · ○ = nein. „Typisch“ beschreibt den Archetyp, keinen bestimmten Anbieter.",
   "Der strukturelle Unterschied ist keine Feature-Zählung. Eine Mailbox speichert Mail und vermietet eine Adresse; ROUT // MAIL speichert keinen Mailkörper und bindet die Adresse an einen tombstoned Datensatz, der nie neu vergeben wird."]),
}
for lang,(t,d,h1,lead,heads,rh,rparas) in COMPARE_I18N.items():
    P("compare",lang,t,d,h1,lead,[
      ("Matrix" if lang=="en" else "Matrix",[],(heads,[list(r) for r in COMPARE_ROWS])),
      (rh,rparas,None)])

P("inspector","en","Inspector — post-quantum envelope, locally — ROUT // MAIL",
 "Run a real X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME envelope in your browser via lazy-loaded Rust/WebAssembly. Nothing is sent anywhere.",
 "Inspector — post-quantum envelope, locally",
 "A real hybrid post-quantum envelope, computed on this device: X25519 + ML-KEM-768 key agreement, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME length-hiding padding. The Rust/WebAssembly kernel loads lazily on first use, has 0 imports, and sends nothing anywhere. Demo keys are ephemeral and never leave the page — production keys are native-only.",
 [("How to check it",["Generate an ephemeral recipient keypair, encrypt a message, then decrypt it. Tamper with one byte of the envelope and decryption must fail closed. Two plaintexts in the same PADME bucket produce envelopes of identical length, so size leaks only the bucket.",
   "Without JavaScript/WebAssembly this page still reads in full; the envelope format, sizes and failure codes are documented on docs.rout.be. The kernel is deterministic given host randomness from crypto.getRandomValues, which is stated plainly because a demo must not pretend to be a mail client."],None)])
for lang,(t,d,h1,lead) in {
 "nl":("Inspector — post-quantum envelope, lokaal — ROUT // MAIL","Draai een echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-envelope in je browser via lazy-geladen Rust/WebAssembly. Er wordt niets verzonden.","Inspector — post-quantum envelope, lokaal","Een echte hybride post-quantum envelope, berekend op dit apparaat: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-lengteverhulling. De Rust/WebAssembly-kernel laadt lazy bij eerste gebruik, heeft 0 imports en verzendt niets. Demo-sleutels zijn efemeer; productiesleutels zijn native-only."),
 "fr":("Inspecteur — enveloppe post-quantique, localement — ROUT // MAIL","Exécutez une vraie enveloppe X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME dans votre navigateur via Rust/WebAssembly chargé paresseusement. Rien n'est envoyé.","Inspecteur — enveloppe post-quantique, localement","Une vraie enveloppe hybride post-quantique, calculée sur cet appareil : X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, bourrage PADME. Le noyau Rust/WebAssembly se charge paresseusement, a 0 import et n'envoie rien. Les clés de démo sont éphémères ; les clés de production sont native-only."),
 "de":("Inspektor — Post-Quantum-Envelope, lokal — ROUT // MAIL","Führen Sie eine echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-Envelope im Browser aus, per lazy geladenem Rust/WebAssembly. Nichts wird gesendet.","Inspektor — Post-Quantum-Envelope, lokal","Eine echte hybride Post-Quantum-Envelope, auf diesem Gerät berechnet: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-Längenverhüllung. Der Rust/WebAssembly-Kernel lädt lazy, hat 0 Imports und sendet nichts. Demo-Schlüssel sind ephemer; Produktionsschlüssel sind native-only.")}.items():
    P("inspector",lang,t,d,h1,lead,PAGES["inspector"]["en"][4])

P("legal","en","Legal — ROUT // MAIL","Legal identity, status and contact for ROUT // MAIL (routmail.eu). Pre-launch static site by ROUT / Delplanche.",
 "Legal","ROUT // MAIL (routmail.eu) is a pre-launch static site by ROUT / Delplanche. No addresses are sold, opened, or operated from this site today.",
 [("Operator and status",["Operator attribution: ROUT / Delplanche. Identity and handle registry: rout.be. Security contact: hallo@rout.be (see /.well-known/security.txt).",
   "This site is a design record. Statements about SMTP behaviour, tiers and policy are design commitments to be verified before launch, not a description of a running service and not an offer. When addresses open, terms will be published here before the first signup, in all four languages."],None),
  ("Trademarks and names",["ROUT, ROUT // MAIL and ROUT // POST are project names of ROUT / Delplanche. Other names on the comparison page are archetype descriptions, not endorsements or claims about named companies."],None)])
P("privacy","en","Privacy — ROUT // MAIL","This static site sets 0 cookies, makes 0 external requests and collects no analytics. The Inspector demo runs entirely on your device.",
 "Privacy — nothing to collect","This static site sets 0 cookies, makes 0 external requests, and collects no analytics. There is no account, no form, and no tracking pixel to consent to.",
 [("What happens on this site",["Pages are static files. Fonts, styles and the Inspector's WebAssembly kernel are served from this origin only, with subresource integrity. The theme toggle remembers your choice in local storage on your device only, after you use it; it is never sent anywhere. The Inspector demo generates ephemeral keys in page memory and sends nothing.",
   "Server logs at the eventual edge are a launch decision that will be documented here before deployment, with retention stated in days, not adjectives. Until then this site is not deployed and collects nothing."],None)])
for page in ["legal","privacy"]:
    for lang in ["nl","fr","de"]:
        t,d,h1,lead,secs = PAGES[page]["en"]
        P(page,lang,t,d,h1,lead,secs)  # EN-canonical body, flagged in llms-full
P("404","en","Not found — ROUT // MAIL","This page does not exist on routmail.eu. The handle record, unlike this URL, is tombstoned rather than recycled.",
 "404 — not found","This page does not exist. A released ROUT handle is tombstoned forever; this URL is simply wrong. Start from the home page, the architecture, or the Inspector.",
 [("Where to go",["Home · Architecture · Security · Compare · Inspector. If you followed a link from elsewhere, the linking page is out of date — this site is pre-launch and its URLs are still settling."],None)])
P("50x","en","Temporary error — ROUT // MAIL","A temporary error on routmail.eu. Static pages should not do this; if you see it after launch, it is a bug worth reporting to hallo@rout.be.",
 "50x — temporary error","Something failed serving a static page, which should not happen. Retry once; if it persists after launch, report it to hallo@rout.be with the URL and time.",
 [("Honest status",["Pre-launch this page exists so the edge has a designed answer instead of a server default. No mail, keys, or accounts are affected by a static-site error: this origin holds none of those."],None)])
for page in ["404","50x"]:
    for lang in ["nl","fr","de"]:
        t,d,h1,lead,secs = PAGES[page]["en"]
        P(page,lang,t,d,h1,lead,secs)

# docs.rout.be — static documentation origin (separate dist)
DOCS = {}
def D(page, lang, title, desc, h1, lead, sections):
    DOCS.setdefault(page, {})[lang] = (title, desc, h1, lead, sections)
D("index","en","Documentation — ROUT","Static documentation for ROUT: the post-quantum envelope format, security.txt clearsigning, and publishing/SEO rules. 0 cookies, 0 external requests.",
 "ROUT documentation","Static documentation, served as files: no account, no tracking, no external requests. Each page has a Markdown twin for machines and mirrors.",
 [("Contents",["PQ envelope v1 — the exact wire format the Inspector demo runs. security.txt — RFC 9116 fields and the owner clearsign ceremony. Publishing — canonical URLs, hreflang, JSON-LD @id, llms.txt disambiguation, sitemap and robots rules for every ROUT static origin."],None)])
D("pq-envelope","en","PQ envelope v1 — ROUT docs","Wire format: X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME. Header 1157 B, public bundle 1216 B, fail-closed error codes.",
 "PQ envelope v1","The envelope the routmail.eu Inspector runs, specified so anyone can reimplement and cross-check it byte-for-byte.",
 [("Wire format",["magic 8 B 'ROUTPQ1\\0' · version 1 B · ephemeral X25519 public key 32 B · ML-KEM-768 ciphertext 1088 B · XChaCha nonce 24 B · padded_len u32 LE · ciphertext padded_len + 16 B tag. Header total 1157 B. Public bundle: X25519 public key 32 B + ML-KEM-768 encapsulation key 1184 B = 1216 B. Secret bundle (demo only): X25519 secret 32 B + ML-KEM seed 64 B = 96 B."],None),
  ("Key derivation",["HKDF-SHA256, IKM = X25519 shared secret || ML-KEM shared secret (hybrid AND: both required), salt = SHA-256(ephemeral public || recipient X25519 public || ML-KEM ciphertext || recipient encapsulation key), info = 'ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305'. AEAD associated data is the full 1157 B header. Plaintext framing inside the AEAD: u32 LE original length || plaintext || zero padding to the PADME bucket."],None),
  ("PADME and limits",["PADME bucket: e=floor(log2(n)), s=floor(log2(e))+1, z=e-s, round up to a multiple of 2^z. Examples: 100→104, 1025→1088, 16388→17408. Plaintext cap 16 KiB in the demo kernel. Note: the earlier #370 Inspector printed PADME(100)=112 with a coarser bucket; Tier-SSS uses the standard PADME formula and says so.",
   "Fail-closed rejection: wrong magic/version, non-PADME padded_len, truncation, trailing bytes, all-zero X25519 shared secret, AEAD failure, inconsistent inner length or non-zero padding. Error codes: -1 length, -2 magic, -3 PADME, -4 AEAD, -5 non-contributory, -6 key, -7 too large."],None),
  ("Randomness boundary",["The WASM kernel has 0 imports and takes randomness explicitly from the host (crypto.getRandomValues): ephemeral X25519 secret 32 B, ML-KEM encapsulation randomness 32 B, nonce 24 B. Deterministic given those inputs, which makes the pinned test vector possible: fixed seed+randomness+'Meet at the archive at nine.' → envelope SHA-256 4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981. Production keys are native-only; the browser demo is a proof, not a client."],None)])
D("security-txt","en","security.txt — ROUT docs","RFC 9116 security.txt for routmail.eu and the owner clearsign ceremony: prepared, fail-closed tooling, never a fabricated signature.",
 "security.txt and clearsigning","Every ROUT static origin publishes /.well-known/security.txt (RFC 9116). The file is prepared unsigned; the PGP clearsignature is an owner ceremony step.",
 [("Fields",["Contact: mailto:hallo@rout.be · Expires: 2027-06-30T00:00:00.000Z · Preferred-Languages: en, nl, fr, de · Canonical: https://routmail.eu/.well-known/security.txt · Policy: https://routmail.eu/security.html. Encryption points to this page until a production key is published by the owner; no placeholder key is ever printed."],None),
  ("Clearsign ceremony (owner)",["tools/clearsign-security-txt.sh fails closed unless ROUT_SECURITY_TXT_KEY_ID names the owner's key. It clearsigns the exact dist file to security.txt.asc, then verifies the signature and that the signed body is byte-identical to the unsigned canonical file. A signature produced by anyone else, or over different bytes, is worse than none — so the tooling refuses to improvise one.",
   "Until that ceremony runs, security-status.json states artifact_signing: pre-fase0-unsigned. Honest unsigned beats theatrical signed."],None)])
D("publishing","en","Publishing rules — ROUT docs","Canonical/hreflang/JSON-LD @id https://rout.be/#org, .md twins, llms.txt disambiguation, xhtml sitemap with git lastmod, robots. Tier-SSS static publishing.",
 "Publishing rules (Tier-SSS)","How every ROUT static origin is published so humans, search engines and language models all read the same record.",
 [("Identity graph",["JSON-LD on every page references the single organisation node @id https://rout.be/#org — never a per-site copy that can drift. WebSite, WebPage and BreadcrumbList nodes hang off that @id. Attribution is ROUT / Delplanche only. A validator parses every page's JSON-LD and fails the build on any other organisation @id."],None),
  ("Twins and disambiguation",["Every HTML page has a Markdown twin at the same path with .md, linked with rel=alternate type=text/markdown. llms.txt disambiguates routmail.eu (public archive site) from app.routmail.eu (account origin), rout.be (identity) and routpost.eu (publishing), and states pre-launch status so models do not invent a signup flow. llms-full.txt carries the full text."],None),
  ("Sitemap and robots",["sitemap.xml lists canonical URLs only, with xhtml:link hreflang alternates for en/nl/fr/de plus x-default, and lastmod taken from git history of the content source — never a build timestamp pretending to be a content change. robots.txt allows crawling, names the sitemap, and explicitly allows the major AI crawlers to read the public record; there is nothing private on a static origin to hide."],None),
  ("Performance gate",["CLS must measure 0 in headless Chromium at desktop and mobile widths, light and dark, before a build is called done: font-display optional with metric-matched fallbacks, reserved space for every dynamic region, content-hashed immutable assets, the PQ kernel lazy-loaded on first use only. A layout shift is a build failure, not a rounding error."],None)])
for page in list(DOCS):
    for lang in ["nl","fr","de"]:
        t,d,h1,lead,secs = DOCS[page]["en"]
        D(page,lang,t,d,h1,lead,secs)  # EN-canonical docs body; UI/nav translated, flagged in llms
