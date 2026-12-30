#!/usr/bin/env python3
"""Reproducible build: routpost.eu static dist. ROUT / Delplanche.
0 external requests, 0 cookies, JS only on Inspector (progressive
enhancement). 32 pages: EN root x-default, /nl/ /fr/ /de/ x
home/architecture/security/legal/privacy/inspector/404/50x.
Prussian ink-blue #1B365D light / #8FB0E8 dark, Archiefpapier/Obsidiaan,
0px radius. Rabbit logo/BIMI/fonts reused from the routmail.eu dist
(hashes in provenance.json). CID compiler is real Rust -> WASM
(site/wasm), rebuilt here; scenario verdicts embedded in the Inspector
pages are computed by running that WASM under node at build time.
Double-builds and asserts identical MANIFEST.sha256. No deploy, no DNS."""
import base64, gzip, hashlib, html, io, json, os, pathlib, re, shutil, subprocess, sys, tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "routpost-eu"
_MAIL_CANDIDATES = [pathlib.Path.home() / "workspace/launch-gate-20261230/site/dist/routmail-eu",
                    ROOT.parent.parent / "tier-sss-20261230/site/dist/routmail-eu",
                    ROOT.parent.parent / "launch-gate-20261230/site/dist/routmail-eu"]
MAIL_DIST = next((c for c in _MAIL_CANDIDATES if (c / "assets/fonts").exists()),
                 _MAIL_CANDIDATES[0])
EPOCH = 1767225600  # 2026-01-01 fixed for reproducibility
LANGS = ["en", "nl", "fr", "de"]
PAGES = ["index", "architecture", "security", "legal", "privacy", "inspector", "404", "50x"]
SITEMAP_PAGES = PAGES[:6]

def _samples(catalogue, cover, read, open_):
    return [
        ("tracked", f'<p>{catalogue}</p>\n<img src="https://cdn.example/cover.png" alt="{cover}">\n'
                    '<img src="https://tracker.example/open.gif" width="1" height="1" alt="">\n'
                    f'<a href="https://shop.example/spring?utm_source=newsletter&utm_medium=email&id=42">{read}</a>'),
        ("clean", f'<p>{catalogue}</p>\n<img src="cid:cover@routpost.eu" alt="{cover}">\n'
                  f'<a href="https://shop.example/spring?id=42">{read}</a>'),
        ("hostile", '<style>@import url(https://fonts.example/x.css);</style>\n'
                    '<script>fetch("https://tracker.example/")</script>\n'
                    f'<a href="javascript:steal()" onclick="track()">{open_}</a>\n'
                    '<form action="https://collect.example/"></form>'),
    ]
SAMPLES_BY_LANG = {
    "en": _samples("Spring catalogue", "Cover", "Read", "Open"),
    "nl": _samples("Voorjaarscatalogus", "Omslag", "Lees", "Open"),
    "fr": _samples("Catalogue de printemps", "Couverture", "Lire", "Ouvrir"),
    "de": _samples("Frühjahrskatalog", "Titelbild", "Lesen", "Öffnen"),
}
SAMPLES = SAMPLES_BY_LANG["en"]

def prefix(lang): return "" if lang == "en" else lang + "/"
def url(lang, page=""):
    return "https://routpost.eu/" + prefix(lang) + (page + ".html" if page and page != "index" else "")
def esc(s): return html.escape(s, quote=True)
def sha256(b): return hashlib.sha256(b).hexdigest()
def sri(b): return "sha384-" + base64.b64encode(hashlib.sha384(b).digest()).decode()
DISCOVERY = ROOT / "discovery" / "routpost.eu"
CHROME_CSS = (DISCOVERY / "assets/chrome.css").read_bytes()
CHROME_SRI = sri(CHROME_CSS)
def preview_rel(lang, name):
    prev = DISCOVERY / "assets" / "preview"
    for cand in (f"{lang}-{name}-og-", f"{lang}-index-og-", "en-index-og-"):
        hits = sorted(prev.glob(cand + "*.png"))
        if hits: return f"assets/preview/{hits[0].name}"
    return "assets/og-1200x630.png"
MD_TWINS = {}
def md_twin(lang, name, title, desc, body):
    text = re.sub(r"<script.*?</script>", "", body, flags=re.S)
    text = re.sub(r"</(h1|h2|h3|p|li|section|div|tr)>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    lines = [l.strip() for l in text.splitlines()]
    text = "\n\n".join(l for l in lines if l)
    return (f"---\ntitle: {json.dumps(title, ensure_ascii=False)}\n"
            f"description: {json.dumps(desc, ensure_ascii=False)}\n"
            f"canonical: {url(lang, name)}\nlang: {lang}\n"
            f"org_id: https://rout.be/#org\nstatus: pre-launch, not deployed\n---\n\n"
            f"# {title}\n\n{desc}\n\n{text}\n\n"
            f"Markdown twin of {url(lang, name)} · ROUT / Delplanche · pre-launch.\n")

C = {
"en": dict(home="Home", arch="Architecture", sec="Security", legal="Legal", privacy="Privacy",
 inspector="Inspector", dark="Dark",
 title="Newsletters with proof of consent — ROUT // POST",
 desc="ROUT // POST sends newsletters only to addresses with a signed double opt-in record. No proof, no send. No tracking pixels, no remote images: a CID compiler rewrites every message before it leaves.",
 h1a="Newsletters with ", h1em="proof of consent", h1b="",
 lead="ROUT // POST sends only to addresses that carry a signed double opt-in record. No proof, no send — and no tracking: every message passes a CID anti-tracking compiler before it leaves.",
 bullets=["Consent is a signed, timestamped record — not a checkbox someone remembers ticking.",
  "Remote images become embedded cid: parts. Tracking pixels are removed, not hidden. Open-tracking is impossible by construction.",
  "Honest status: this static site is built and verified locally; it is not deployed yet, and sending is not open."],
 signup="Sign in or sign up at rout.be",
 status="Status: pre-launch. Artifact signing: pre-Fase-0 (unsigned). See security-status.json.",
 js="0 cookies · 0 external requests · JavaScript only on the Inspector page (progressive enhancement; every other page works with JavaScript off)",
 card1="Consent record · signed", card1n="Double opt-in, timestamped and signed. The record travels with the address; without it the sender refuses.",
 card2="Compiled message · cid:", card2n="Images embedded as cid: parts, pixel removed, tracking parameters stripped. What leaves is what you can inspect.",
 cardnote="One-click unsubscribe on every message (RFC 8058), honoured immediately. A complaint breaker stops a list below 0.08% complaints — before providers do.",
 explore="Read the architecture", explore2="Read the security model", stamp="ROUT·EU<br>CONSENT<br>SIGNED", signed_line="opt-in · 2026-01-01T09:00Z · signed", lang_label="Language", mask_word="mask",
 arch_h="Architecture", arch_lead="A sending pipeline where consent, compilation and reputation are separate boundaries — so a failure in one cannot silently become a failure in all.",
 arch_secs=[("Consent ledger first","No address enters a list without a signed double opt-in record: timestamp, source, and the exact wording shown. The ledger is append-only; unsubscribes are records too, honoured immediately and never overwritten.",
        ["Signed GDPR opt-in per address, verifiable after the fact","RFC 8058 one-click unsubscribe on every message","Suppression is permanent: a removed address cannot be re-added by import"]),
       ("CID anti-tracking compiler","Every message is compiled before sending. Remote images are fetched once, embedded as cid: parts, and the HTML is rewritten; tracking pixels, scripts, event handlers and tracking query parameters are stripped. The recipient's client makes zero requests to read your mail.",
        ["0 remote images, 0 open-tracking pixels in compiled output","utm_* / mc_eid / fbclid parameters stripped from links","The same compiler runs in your browser on the Inspector page"]),
       ("Role split: routpost.eu, app.routpost.eu, rout.be","This site is static and holds no accounts. The sending console lives on app.routpost.eu, an isolated origin with OIDC + PKCE + DPoP through ROUT. Identity itself stays at rout.be; a compromised newsletter session is not a compromised identity.",
        ["routpost.eu — static, cookie-free, Null MX (accepts no mail)","app.routpost.eu — isolated console origin, DPoP-bound tokens","rout.be — identity, passkeys, the handle record"]),
       ("Web archives in a separate sandbox","Public web archives of sent issues live on a separate registrable domain (eTLD+1), sandboxed from both the console and the identity core. Archive HTML is compiler output, never raw sender HTML.",
        ["Separate eTLD+1, strict CSP, no cookies","Compiler output only — sender HTML is never served raw"]),
       ("Complaint breaker and honest sending","Reputation is a safety system, not a growth metric. If complaints approach 0.08% the list stops automatically and a human reviews consent records before anything resumes.",
        ["Breaker threshold < 0.08% complaints, fail-closed","SPF, DKIM and DMARC aligned on the sending subdomain","BIMI with the ROUT mark, so the sender is recognisable"])],
 sec_h="Security", sec_lead="What this design protects, what it does not, and the standards it is modelled on. Everything below is a design target until sending opens — nothing here claims to be live.",
 sec_secs=[("ROUT-POLICY-V2, applied to sending","The same policy family as the rest of ROUT: fail-closed defaults, no implicit trust, third-party verifiability. A message that cannot prove consent or cannot compile cleanly does not send.",
       ["No proof, no send — consent checked per recipient, per issue","Compiler verdicts are deterministic and inspectable"]),
      ("Native-Only Lock","Sending is bound to the ROUT identity record. There is no password login to phish and no shared cookie between routpost.eu, the console, and rout.be.",
       ["Passkeys through ROUT, DPoP-bound console tokens","Origin separation: static site, console, identity"]),
      ("What this protects","Recipients from open-tracking and remote-content surveillance; senders from silently mailing people who never consented; lists from reputation collapse through one bad import.",
       ["0 tracking pixels, 0 remote images after compilation","Signed consent records survive staff and tool changes"]),
      ("What this does not protect","It cannot stop a recipient forwarding a message, a mailbox provider scanning content, or a sender writing deceptive copy. Consent proof is not content approval.",
       ["Forwarding and provider-side scanning are out of scope","Deceptive content remains the sender's legal responsibility"]),
      ("Standards matrix (design targets)","Modelled on the RFCs below. Labelled design-target/modelled, never live, until sending opens and each row is proven on the wire.",
       [])],
 rfc=[("RFC 8058","One-click unsubscribe","design-target"),("RFC 2369","List-Unsubscribe header","design-target"),
      ("RFC 7489","DMARC p=reject on sending subdomain","design-target"),("RFC 6376","DKIM signing","design-target"),
      ("RFC 7208","SPF -all","design-target"),("RFC 7505","Null MX on routpost.eu (accepts no mail)","design-target"),
      ("RFC 5322","Message format","modelled"),("BIMI (draft)","Brand mark in supporting clients","design-target")],
 rfc_h=["Standard","Use","Status"],
 legal_h="Legal", legal_b=["Publisher: ROUT / Delplanche. Contact: hallo@rout.be.",
  "ROUT // POST is not yet offered as a service. Nothing on this site is an offer, a price, or a delivery date.",
  "routpost.eu accepts no mail (Null MX, RFC 7505): it is a defensive, static origin. Sending, when it opens, uses a separate aligned subdomain. Write to hallo@rout.be instead.",
  "Consent terms will be published here before the first list is created — not after."],
 priv_h="Privacy", priv_b=["This static site sets 0 cookies, loads 0 external requests, and runs JavaScript only on the Inspector page, locally in your browser. Nothing you paste into the Inspector leaves your device.",
  "The web server that will host this site may log requests for security and operations; the exact retention will be stated here before launch.",
  "Questions: hallo@rout.be."],
 insp_h="Inspector — CID compiler",
 insp_lead="Paste newsletter HTML and compile it with the real Rust kernel, running as WebAssembly in your browser. Remote images become cid: parts; pixels, scripts, handlers and tracking parameters are stripped. Nothing leaves your device.",
 insp_btn="Compile", insp_out="Compiled output", insp_verdict="Verdict",
 scen_h="Worked examples (verdicts computed by the same WASM at build time; readable with JavaScript off)",
 scen_names=["Tracked newsletter","Already clean (cid:)","Hostile HTML"],
 mask_labels={1:"external reference",2:"tracking pixel",4:"script",8:"handler / javascript: URL",
  16:"remote CSS",32:"tracking parameters",64:"form / iframe / meta refresh",128:"cid: part kept",256:"oversize — refused"},
 stat_labels=["external images","cid: rewrites","pixels removed","scripts removed","handlers removed","parameters stripped","bytes in","bytes out"],
 clean="clean — nothing to strip",
 nf_h="Not found", nf_b="This page does not exist. The archive is small and static; start from the home page.",
 err_h="Server error", err_b="Something failed on the server side. This static site has no account state to lose; try again shortly.",
 foot="ROUT / Delplanche · 0 cookies · 0 external requests · pre-launch, not deployed"),
"nl": dict(home="Home", arch="Architectuur", sec="Beveiliging", legal="Juridisch", privacy="Privacy",
 inspector="Inspector", dark="Donker",
 title="Nieuwsbrieven met toestemmingsbewijs — ROUT // POST",
 desc="ROUT // POST verstuurt nieuwsbrieven alleen naar adressen met een ondertekend double-opt-in-record. Geen bewijs, geen verzending. Geen trackingpixels, geen externe afbeeldingen: een CID-compiler herschrijft elk bericht vóór vertrek.",
 h1a="Nieuwsbrieven met ", h1em="toestemmingsbewijs", h1b="",
 lead="ROUT // POST verstuurt alleen naar adressen met een ondertekend double-opt-in-record. Geen bewijs, geen verzending — en geen tracking: elk bericht passeert een CID anti-tracking-compiler vóór het vertrekt.",
 bullets=["Toestemming is een ondertekend record met tijdstempel — geen vinkje dat iemand zich herinnert.",
  "Externe afbeeldingen worden ingebedde cid:-delen. Trackingpixels worden verwijderd, niet verborgen. Open-tracking is constructief onmogelijk.",
  "Eerlijke status: deze statische site is lokaal gebouwd en geverifieerd; ze is nog niet gedeployed en verzending is niet open."],
 signup="Aanmelden of registreren op rout.be",
 status="Status: pre-launch. Artefact-ondertekening: pre-Fase-0 (niet ondertekend). Zie security-status.json.",
 js="0 cookies · 0 externe verzoeken · JavaScript alleen op de Inspector-pagina (progressieve verbetering; elke andere pagina werkt zonder JavaScript)",
 card1="Toestemmingsrecord · ondertekend", card1n="Double opt-in, met tijdstempel en handtekening. Het record reist mee met het adres; zonder record weigert de verzender.",
 card2="Gecompileerd bericht · cid:", card2n="Afbeeldingen ingebed als cid:-delen, pixel verwijderd, trackingparameters gestript. Wat vertrekt, kun je inspecteren.",
 cardnote="One-click uitschrijven op elk bericht (RFC 8058), onmiddellijk gehonoreerd. Een klachten-breaker stopt een lijst onder 0,08% klachten — vóór providers dat doen.",
 explore="Lees de architectuur", explore2="Lees het beveiligingsmodel", stamp="ROUT·EU<br>TOESTEMMING<br>ONDERTEKEND", signed_line="opt-in · 2026-01-01T09:00Z · ondertekend", lang_label="Taal", mask_word="masker",
 arch_h="Architectuur", arch_lead="Een verzendpijplijn waarin toestemming, compilatie en reputatie aparte grenzen zijn — zodat een falen in één grens niet stilzwijgend een falen in alle wordt.",
 arch_secs=[("Eerst het toestemmingsregister","Geen adres komt op een lijst zonder ondertekend double-opt-in-record: tijdstempel, bron en de exacte getoonde tekst. Het register is append-only; uitschrijvingen zijn ook records, onmiddellijk gehonoreerd en nooit overschreven.",
        ["Ondertekende GDPR-opt-in per adres, achteraf verifieerbaar","RFC 8058 one-click uitschrijven op elk bericht","Suppressie is permanent: een verwijderd adres kan niet via import terugkeren"]),
       ("CID anti-tracking-compiler","Elk bericht wordt vóór verzending gecompileerd. Externe afbeeldingen worden één keer opgehaald, ingebed als cid:-delen en de HTML wordt herschreven; trackingpixels, scripts, event handlers en trackingparameters worden gestript. De mailclient van de ontvanger doet nul verzoeken om je mail te lezen.",
        ["0 externe afbeeldingen, 0 open-trackingpixels in de output","utm_* / mc_eid / fbclid-parameters gestript uit links","Dezelfde compiler draait in je browser op de Inspector-pagina"]),
       ("Rolscheiding: routpost.eu, app.routpost.eu, rout.be","Deze site is statisch en heeft geen accounts. De verzendconsole leeft op app.routpost.eu, een geïsoleerde origin met OIDC + PKCE + DPoP via ROUT. Identiteit blijft op rout.be; een gecompromitteerde nieuwsbriefsessie is geen gecompromitteerde identiteit.",
        ["routpost.eu — statisch, cookie-vrij, Null MX (aanvaardt geen mail)","app.routpost.eu — geïsoleerde console-origin, DPoP-gebonden tokens","rout.be — identiteit, passkeys, het handle-record"]),
       ("Webarchieven in een aparte sandbox","Publieke webarchieven van verzonden edities leven op een apart registreerbaar domein (eTLD+1), gesandboxed van console en identiteitskern. Archief-HTML is compiler-output, nooit ruwe verzender-HTML.",
        ["Apart eTLD+1, strikte CSP, geen cookies","Alleen compiler-output — verzender-HTML wordt nooit ruw geserveerd"]),
       ("Klachten-breaker en eerlijk verzenden","Reputatie is een veiligheidssysteem, geen groeimetriek. Naderen klachten 0,08%, dan stopt de lijst automatisch en controleert een mens de toestemmingsrecords vóór er iets hervat.",
        ["Breaker-drempel < 0,08% klachten, fail-closed","SPF, DKIM en DMARC uitgelijnd op het verzendsubdomein","BIMI met het ROUT-merk, zodat de verzender herkenbaar is"])],
 sec_h="Beveiliging", sec_lead="Wat dit ontwerp beschermt, wat niet, en de standaarden waarop het gemodelleerd is. Alles hieronder is een ontwerpdoel tot verzending opent — niets beweert live te zijn.",
 sec_secs=[("ROUT-POLICY-V2, toegepast op verzending","Dezelfde beleidsfamilie als de rest van ROUT: fail-closed standaarden, geen impliciet vertrouwen, verifieerbaarheid door derden. Een bericht dat geen toestemming kan bewijzen of niet schoon compileert, vertrekt niet.",
       ["Geen bewijs, geen verzending — toestemming per ontvanger, per editie","Compiler-oordelen zijn deterministisch en inspecteerbaar"]),
      ("Native-Only Lock","Verzending is gebonden aan het ROUT-identiteitsrecord. Er is geen wachtwoordlogin om te phishen en geen gedeelde cookie tussen routpost.eu, de console en rout.be.",
       ["Passkeys via ROUT, DPoP-gebonden console-tokens","Origin-scheiding: statische site, console, identiteit"]),
      ("Wat dit beschermt","Ontvangers tegen open-tracking en externe-content-surveillance; verzenders tegen stilzwijgend mailen naar wie nooit toestemming gaf; lijsten tegen reputatie-instorting door één slechte import.",
       ["0 trackingpixels, 0 externe afbeeldingen na compilatie","Ondertekende toestemmingsrecords overleven personeels- en toolwissels"]),
      ("Wat dit niet beschermt","Het kan niet verhinderen dat een ontvanger doorstuurt, dat een mailboxprovider inhoud scant, of dat een verzender misleidende tekst schrijft. Toestemmingsbewijs is geen inhoudsgoedkeuring.",
       ["Doorsturen en provider-scanning vallen buiten scope","Misleidende inhoud blijft de juridische verantwoordelijkheid van de verzender"]),
      ("Standaardenmatrix (ontwerpdoelen)","Gemodelleerd op onderstaande RFC's. Gelabeld ontwerpdoel/gemodelleerd, nooit live, tot verzending opent en elke rij op de draad bewezen is.",
       [])],
 rfc=[("RFC 8058","One-click uitschrijven","ontwerpdoel"),("RFC 2369","List-Unsubscribe-header","ontwerpdoel"),
      ("RFC 7489","DMARC p=reject op verzendsubdomein","ontwerpdoel"),("RFC 6376","DKIM-ondertekening","ontwerpdoel"),
      ("RFC 7208","SPF -all","ontwerpdoel"),("RFC 7505","Null MX op routpost.eu (aanvaardt geen mail)","ontwerpdoel"),
      ("RFC 5322","Berichtformaat","gemodelleerd"),("BIMI (draft)","Merkteken in ondersteunende clients","ontwerpdoel")],
 rfc_h=["Standaard","Gebruik","Status"],
 legal_h="Juridisch", legal_b=["Uitgever: ROUT / Delplanche. Contact: hallo@rout.be.",
  "ROUT // POST wordt nog niet als dienst aangeboden. Niets op deze site is een aanbod, een prijs of een leverdatum.",
  "routpost.eu aanvaardt geen mail (Null MX, RFC 7505): het is een defensieve, statische origin. Verzending gebruikt, zodra ze opent, een apart uitgelijnd subdomein. Schrijf naar hallo@rout.be.",
  "Toestemmingsvoorwaarden worden hier gepubliceerd vóór de eerste lijst wordt aangemaakt — niet erna."],
 priv_h="Privacy", priv_b=["Deze statische site plaatst 0 cookies, laadt 0 externe verzoeken en draait JavaScript alleen op de Inspector-pagina, lokaal in je browser. Niets wat je in de Inspector plakt, verlaat je toestel.",
  "De webserver die deze site zal hosten kan verzoeken loggen voor beveiliging en werking; de exacte retentie staat hier vóór de lancering.",
  "Vragen: hallo@rout.be."],
 insp_h="Inspector — CID-compiler",
 insp_lead="Plak nieuwsbrief-HTML en compileer ze met de echte Rust-kern, als WebAssembly in je browser. Externe afbeeldingen worden cid:-delen; pixels, scripts, handlers en trackingparameters worden gestript. Niets verlaat je toestel.",
 insp_btn="Compileer", insp_out="Gecompileerde output", insp_verdict="Oordeel",
 scen_h="Uitgewerkte voorbeelden (oordelen berekend door dezelfde WASM bij het bouwen; leesbaar zonder JavaScript)",
 scen_names=["Nieuwsbrief met tracking","Al schoon (cid:)","Vijandige HTML"],
 mask_labels={1:"externe verwijzing",2:"trackingpixel",4:"script",8:"handler / javascript:-URL",
  16:"externe CSS",32:"trackingparameters",64:"formulier / iframe / meta-refresh",128:"cid:-deel behouden",256:"te groot — geweigerd"},
 stat_labels=["externe afbeeldingen","cid:-herschrijvingen","pixels verwijderd","scripts verwijderd","handlers verwijderd","parameters gestript","bytes in","bytes uit"],
 clean="schoon — niets te strippen",
 nf_h="Niet gevonden", nf_b="Deze pagina bestaat niet. Het archief is klein en statisch; begin op de homepagina.",
 err_h="Serverfout", err_b="Er ging iets mis aan serverzijde. Deze statische site heeft geen accountstatus om te verliezen; probeer het straks opnieuw.",
 foot="ROUT / Delplanche · 0 cookies · 0 externe verzoeken · pre-launch, niet gedeployed"),
"fr": dict(home="Accueil", arch="Architecture", sec="Sécurité", legal="Mentions légales", privacy="Confidentialité",
 inspector="Inspecteur", dark="Sombre",
 title="Des newsletters avec preuve de consentement — ROUT // POST",
 desc="ROUT // POST n'envoie qu'aux adresses disposant d'un enregistrement double opt-in signé. Pas de preuve, pas d'envoi. Aucun pixel de suivi, aucune image distante : un compilateur CID réécrit chaque message avant son départ.",
 h1a="Des newsletters avec ", h1em="preuve de consentement", h1b="",
 lead="ROUT // POST n'envoie qu'aux adresses portant un enregistrement double opt-in signé. Pas de preuve, pas d'envoi — et aucun suivi : chaque message passe un compilateur anti-suivi CID avant de partir.",
 bullets=["Le consentement est un enregistrement signé et horodaté — pas une case dont on se souvient.",
  "Les images distantes deviennent des parties cid: intégrées. Les pixels de suivi sont supprimés, pas masqués. Le suivi d'ouverture est impossible par construction.",
  "Statut honnête : ce site statique est construit et vérifié localement ; il n'est pas encore déployé et l'envoi n'est pas ouvert."],
 signup="Se connecter ou s'inscrire sur rout.be",
 status="Statut : pré-lancement. Signature d'artefact : pré-Fase-0 (non signé). Voir security-status.json.",
 js="0 cookies · 0 requêtes externes · JavaScript uniquement sur la page Inspecteur (amélioration progressive ; toutes les autres pages fonctionnent sans JavaScript)",
 card1="Enregistrement de consentement · signé", card1n="Double opt-in, horodaté et signé. L'enregistrement voyage avec l'adresse ; sans lui, l'expéditeur refuse.",
 card2="Message compilé · cid:", card2n="Images intégrées en parties cid:, pixel supprimé, paramètres de suivi retirés. Ce qui part est ce que vous pouvez inspecter.",
 cardnote="Désinscription en un clic sur chaque message (RFC 8058), honorée immédiatement. Un disjoncteur de plaintes arrête une liste sous 0,08 % de plaintes — avant les fournisseurs.",
 explore="Lire l'architecture", explore2="Lire le modèle de sécurité", stamp="ROUT·EU<br>CONSENTEMENT<br>SIGNÉ", signed_line="opt-in · 2026-01-01T09:00Z · signé", lang_label="Langue", mask_word="masque",
 arch_h="Architecture", arch_lead="Un pipeline d'envoi où consentement, compilation et réputation sont des frontières séparées — pour qu'une défaillance de l'une ne devienne pas silencieusement celle de toutes.",
 arch_secs=[("D'abord le registre de consentement","Aucune adresse n'entre dans une liste sans enregistrement double opt-in signé : horodatage, source et texte exact affiché. Le registre est append-only ; les désinscriptions sont aussi des enregistrements, honorées immédiatement et jamais écrasées.",
        ["Opt-in RGPD signé par adresse, vérifiable après coup","Désinscription en un clic RFC 8058 sur chaque message","La suppression est permanente : une adresse retirée ne revient pas par import"]),
       ("Compilateur anti-suivi CID","Chaque message est compilé avant l'envoi. Les images distantes sont récupérées une fois, intégrées comme parties cid:, et le HTML est réécrit ; pixels de suivi, scripts, gestionnaires d'événements et paramètres de suivi sont retirés. Le client du destinataire ne fait aucune requête pour lire votre mail.",
        ["0 image distante, 0 pixel d'ouverture dans la sortie compilée","Paramètres utm_* / mc_eid / fbclid retirés des liens","Le même compilateur tourne dans votre navigateur, page Inspecteur"]),
       ("Séparation des rôles : routpost.eu, app.routpost.eu, rout.be","Ce site est statique et sans comptes. La console d'envoi vit sur app.routpost.eu, origine isolée avec OIDC + PKCE + DPoP via ROUT. L'identité reste sur rout.be ; une session newsletter compromise n'est pas une identité compromise.",
        ["routpost.eu — statique, sans cookies, Null MX (n'accepte aucun mail)","app.routpost.eu — origine console isolée, jetons liés DPoP","rout.be — identité, passkeys, l'enregistrement du handle"]),
       ("Archives web en bac à sable séparé","Les archives web publiques des numéros envoyés vivent sur un domaine enregistrable séparé (eTLD+1), isolé de la console et du cœur d'identité. Le HTML d'archive est une sortie du compilateur, jamais le HTML brut de l'expéditeur.",
        ["eTLD+1 séparé, CSP stricte, aucun cookie","Sortie du compilateur uniquement — le HTML expéditeur n'est jamais servi brut"]),
       ("Disjoncteur de plaintes et envoi honnête","La réputation est un système de sécurité, pas une métrique de croissance. Si les plaintes approchent 0,08 %, la liste s'arrête automatiquement et un humain vérifie les consentements avant toute reprise.",
        ["Seuil du disjoncteur < 0,08 % de plaintes, fail-closed","SPF, DKIM et DMARC alignés sur le sous-domaine d'envoi","BIMI avec la marque ROUT, pour un expéditeur reconnaissable"])],
 sec_h="Sécurité", sec_lead="Ce que cette conception protège, ce qu'elle ne protège pas, et les standards sur lesquels elle est modélisée. Tout ci-dessous est un objectif de conception jusqu'à l'ouverture de l'envoi — rien ne prétend être en production.",
 sec_secs=[("ROUT-POLICY-V2, appliquée à l'envoi","La même famille de politique que le reste de ROUT : défauts fail-closed, aucune confiance implicite, vérifiabilité par des tiers. Un message qui ne peut prouver le consentement ou compiler proprement ne part pas.",
       ["Pas de preuve, pas d'envoi — consentement vérifié par destinataire, par numéro","Les verdicts du compilateur sont déterministes et inspectables"]),
      ("Native-Only Lock","L'envoi est lié à l'enregistrement d'identité ROUT. Aucune connexion par mot de passe à hameçonner, aucun cookie partagé entre routpost.eu, la console et rout.be.",
       ["Passkeys via ROUT, jetons console liés DPoP","Séparation des origines : site statique, console, identité"]),
      ("Ce que cela protège","Les destinataires contre le suivi d'ouverture et la surveillance par contenu distant ; les expéditeurs contre l'envoi silencieux à qui n'a jamais consenti ; les listes contre l'effondrement de réputation par un mauvais import.",
       ["0 pixel de suivi, 0 image distante après compilation","Les consentements signés survivent aux changements d'équipe et d'outil"]),
      ("Ce que cela ne protège pas","Cela n'empêche ni le transfert par un destinataire, ni l'analyse par un fournisseur de messagerie, ni un texte trompeur. La preuve de consentement n'est pas une approbation du contenu.",
       ["Transfert et analyse côté fournisseur hors périmètre","Le contenu trompeur reste la responsabilité légale de l'expéditeur"]),
      ("Matrice des standards (objectifs de conception)","Modélisée sur les RFC ci-dessous. Étiquetée objectif/modélisé, jamais en production, jusqu'à l'ouverture et la preuve sur le fil de chaque ligne.",
       [])],
 rfc=[("RFC 8058","Désinscription en un clic","objectif"),("RFC 2369","En-tête List-Unsubscribe","objectif"),
      ("RFC 7489","DMARC p=reject sur le sous-domaine d'envoi","objectif"),("RFC 6376","Signature DKIM","objectif"),
      ("RFC 7208","SPF -all","objectif"),("RFC 7505","Null MX sur routpost.eu (n'accepte aucun mail)","objectif"),
      ("RFC 5322","Format de message","modélisé"),("BIMI (draft)","Marque dans les clients compatibles","objectif")],
 rfc_h=["Standard","Usage","Statut"],
 legal_h="Mentions légales", legal_b=["Éditeur : ROUT / Delplanche. Contact : hallo@rout.be.",
  "ROUT // POST n'est pas encore proposé comme service. Rien sur ce site n'est une offre, un prix ou une date de livraison.",
  "routpost.eu n'accepte aucun mail (Null MX, RFC 7505) : c'est une origine statique et défensive. L'envoi, à son ouverture, utilisera un sous-domaine aligné séparé. Écrivez à hallo@rout.be.",
  "Les conditions de consentement seront publiées ici avant la création de la première liste — pas après."],
 priv_h="Confidentialité", priv_b=["Ce site statique ne dépose aucun cookie, ne charge aucune requête externe et n'exécute JavaScript que sur la page Inspecteur, localement dans votre navigateur. Rien de ce que vous y collez ne quitte votre appareil.",
  "Le serveur qui hébergera ce site pourra journaliser les requêtes pour la sécurité et l'exploitation ; la rétention exacte sera indiquée ici avant le lancement.",
  "Questions : hallo@rout.be."],
 insp_h="Inspecteur — compilateur CID",
 insp_lead="Collez du HTML de newsletter et compilez-le avec le vrai noyau Rust, en WebAssembly dans votre navigateur. Les images distantes deviennent des parties cid: ; pixels, scripts, gestionnaires et paramètres de suivi sont retirés. Rien ne quitte votre appareil.",
 insp_btn="Compiler", insp_out="Sortie compilée", insp_verdict="Verdict",
 scen_h="Exemples travaillés (verdicts calculés par le même WASM à la construction ; lisibles sans JavaScript)",
 scen_names=["Newsletter avec suivi","Déjà propre (cid:)","HTML hostile"],
 mask_labels={1:"référence externe",2:"pixel de suivi",4:"script",8:"gestionnaire / URL javascript:",
  16:"CSS distant",32:"paramètres de suivi",64:"formulaire / iframe / meta refresh",128:"partie cid: conservée",256:"trop grand — refusé"},
 stat_labels=["images externes","réécritures cid:","pixels supprimés","scripts supprimés","gestionnaires supprimés","paramètres retirés","octets en entrée","octets en sortie"],
 clean="propre — rien à retirer",
 nf_h="Introuvable", nf_b="Cette page n'existe pas. L'archive est petite et statique ; partez de la page d'accueil.",
 err_h="Erreur serveur", err_b="Quelque chose a échoué côté serveur. Ce site statique n'a aucun état de compte à perdre ; réessayez bientôt.",
 foot="ROUT / Delplanche · 0 cookies · 0 requêtes externes · pré-lancement, non déployé"),
"de": dict(home="Start", arch="Architektur", sec="Sicherheit", legal="Rechtliches", privacy="Datenschutz",
 inspector="Inspektor", dark="Dunkel",
 title="Newsletter mit Einwilligungsnachweis — ROUT // POST",
 desc="ROUT // POST sendet Newsletter nur an Adressen mit signiertem Double-Opt-in-Datensatz. Kein Nachweis, kein Versand. Keine Tracking-Pixel, keine Remote-Bilder: ein CID-Compiler schreibt jede Nachricht vor dem Versand um.",
 h1a="Newsletter mit ", h1em="Einwilligungsnachweis", h1b="",
 lead="ROUT // POST sendet nur an Adressen mit signiertem Double-Opt-in-Datensatz. Kein Nachweis, kein Versand — und kein Tracking: jede Nachricht durchläuft vor dem Versand einen CID-Anti-Tracking-Compiler.",
 bullets=["Einwilligung ist ein signierter, zeitgestempelter Datensatz — kein Häkchen, an das sich jemand erinnert.",
  "Remote-Bilder werden eingebettete cid:-Teile. Tracking-Pixel werden entfernt, nicht versteckt. Öffnungs-Tracking ist konstruktiv unmöglich.",
  "Ehrlicher Status: diese statische Seite ist lokal gebaut und verifiziert; sie ist noch nicht deployt und der Versand ist nicht offen."],
 signup="Bei rout.be anmelden oder registrieren",
 status="Status: Pre-Launch. Artefakt-Signatur: pre-Fase-0 (unsigniert). Siehe security-status.json.",
 js="0 Cookies · 0 externe Anfragen · JavaScript nur auf der Inspektor-Seite (progressive Verbesserung; jede andere Seite funktioniert ohne JavaScript)",
 card1="Einwilligungsdatensatz · signiert", card1n="Double Opt-in, zeitgestempelt und signiert. Der Datensatz reist mit der Adresse; ohne ihn verweigert der Versender.",
 card2="Kompilierte Nachricht · cid:", card2n="Bilder als cid:-Teile eingebettet, Pixel entfernt, Tracking-Parameter gestrippt. Was rausgeht, lässt sich inspizieren.",
 cardnote="One-Click-Abmeldung in jeder Nachricht (RFC 8058), sofort honoriert. Ein Beschwerde-Breaker stoppt eine Liste unter 0,08 % Beschwerden — bevor Anbieter es tun.",
 explore="Architektur lesen", explore2="Sicherheitsmodell lesen", stamp="ROUT·EU<br>EINWILLIGUNG<br>SIGNIERT", signed_line="opt-in · 2026-01-01T09:00Z · signiert", lang_label="Sprache", mask_word="Maske",
 arch_h="Architektur", arch_lead="Eine Versandpipeline, in der Einwilligung, Kompilierung und Reputation getrennte Grenzen sind — damit ein Fehler in einer nicht still zum Fehler in allen wird.",
 arch_secs=[("Zuerst das Einwilligungsregister","Keine Adresse kommt ohne signierten Double-Opt-in-Datensatz auf eine Liste: Zeitstempel, Quelle und der exakt gezeigte Wortlaut. Das Register ist append-only; Abmeldungen sind ebenfalls Datensätze, sofort honoriert und nie überschrieben.",
        ["Signiertes DSGVO-Opt-in pro Adresse, nachträglich verifizierbar","RFC 8058 One-Click-Abmeldung in jeder Nachricht","Suppression ist permanent: eine entfernte Adresse kehrt per Import nicht zurück"]),
       ("CID-Anti-Tracking-Compiler","Jede Nachricht wird vor dem Versand kompiliert. Remote-Bilder werden einmal geholt, als cid:-Teile eingebettet und das HTML umgeschrieben; Tracking-Pixel, Skripte, Event-Handler und Tracking-Parameter werden gestrippt. Der Client des Empfängers stellt null Anfragen, um Ihre Mail zu lesen.",
        ["0 Remote-Bilder, 0 Öffnungs-Pixel in der kompilierten Ausgabe","utm_* / mc_eid / fbclid-Parameter aus Links gestrippt","Derselbe Compiler läuft im Browser auf der Inspektor-Seite"]),
       ("Rollentrennung: routpost.eu, app.routpost.eu, rout.be","Diese Seite ist statisch und kontofrei. Die Versandkonsole lebt auf app.routpost.eu, einer isolierten Origin mit OIDC + PKCE + DPoP über ROUT. Identität bleibt bei rout.be; eine kompromittierte Newsletter-Sitzung ist keine kompromittierte Identität.",
        ["routpost.eu — statisch, cookie-frei, Null MX (nimmt keine Mail an)","app.routpost.eu — isolierte Konsolen-Origin, DPoP-gebundene Tokens","rout.be — Identität, Passkeys, der Handle-Datensatz"]),
       ("Web-Archive in getrennter Sandbox","Öffentliche Web-Archive versendeter Ausgaben leben auf einer getrennten registrierbaren Domain (eTLD+1), abgeschottet von Konsole und Identitätskern. Archiv-HTML ist Compiler-Ausgabe, nie rohes Versender-HTML.",
        ["Getrennte eTLD+1, strikte CSP, keine Cookies","Nur Compiler-Ausgabe — Versender-HTML wird nie roh ausgeliefert"]),
       ("Beschwerde-Breaker und ehrlicher Versand","Reputation ist ein Sicherheitssystem, keine Wachstumsmetrik. Nähern sich Beschwerden 0,08 %, stoppt die Liste automatisch und ein Mensch prüft die Einwilligungen vor jeder Fortsetzung.",
        ["Breaker-Schwelle < 0,08 % Beschwerden, fail-closed","SPF, DKIM und DMARC auf der Versand-Subdomain ausgerichtet","BIMI mit der ROUT-Marke, damit der Versender erkennbar ist"])],
 sec_h="Sicherheit", sec_lead="Was dieses Design schützt, was nicht, und die Standards, nach denen es modelliert ist. Alles unten ist ein Designziel bis zur Öffnung des Versands — nichts behauptet, live zu sein.",
 sec_secs=[("ROUT-POLICY-V2, auf den Versand angewandt","Dieselbe Policy-Familie wie der Rest von ROUT: fail-closed Defaults, kein implizites Vertrauen, Verifizierbarkeit durch Dritte. Eine Nachricht, die Einwilligung nicht beweisen oder nicht sauber kompilieren kann, geht nicht raus.",
       ["Kein Nachweis, kein Versand — Einwilligung pro Empfänger, pro Ausgabe","Compiler-Urteile sind deterministisch und inspizierbar"]),
      ("Native-Only Lock","Versand ist an den ROUT-Identitätsdatensatz gebunden. Es gibt kein Passwort-Login zum Phishen und kein geteiltes Cookie zwischen routpost.eu, Konsole und rout.be.",
       ["Passkeys über ROUT, DPoP-gebundene Konsolen-Tokens","Origin-Trennung: statische Seite, Konsole, Identität"]),
      ("Was dies schützt","Empfänger vor Öffnungs-Tracking und Remote-Content-Überwachung; Versender vor stillem Mailen an Personen ohne Einwilligung; Listen vor Reputationskollaps durch einen schlechten Import.",
       ["0 Tracking-Pixel, 0 Remote-Bilder nach Kompilierung","Signierte Einwilligungen überleben Team- und Toolwechsel"]),
      ("Was dies nicht schützt","Es kann Weiterleitung durch Empfänger, Inhalts-Scanning durch Mailbox-Anbieter oder irreführende Texte nicht verhindern. Einwilligungsnachweis ist keine Inhaltsfreigabe.",
       ["Weiterleitung und anbieterseitiges Scanning außerhalb des Umfangs","Irreführende Inhalte bleiben rechtliche Verantwortung des Versenders"]),
      ("Standardmatrix (Designziele)","Modelliert nach den RFCs unten. Als Designziel/modelliert gekennzeichnet, nie live, bis der Versand öffnet und jede Zeile auf dem Draht bewiesen ist.",
       [])],
 rfc=[("RFC 8058","One-Click-Abmeldung","Designziel"),("RFC 2369","List-Unsubscribe-Header","Designziel"),
      ("RFC 7489","DMARC p=reject auf Versand-Subdomain","Designziel"),("RFC 6376","DKIM-Signatur","Designziel"),
      ("RFC 7208","SPF -all","Designziel"),("RFC 7505","Null MX auf routpost.eu (nimmt keine Mail an)","Designziel"),
      ("RFC 5322","Nachrichtenformat","modelliert"),("BIMI (Draft)","Marke in unterstützenden Clients","Designziel")],
 rfc_h=["Standard","Einsatz","Status"],
 legal_h="Rechtliches", legal_b=["Herausgeber: ROUT / Delplanche. Kontakt: hallo@rout.be.",
  "ROUT // POST wird noch nicht als Dienst angeboten. Nichts auf dieser Seite ist ein Angebot, ein Preis oder ein Lieferdatum.",
  "routpost.eu nimmt keine Mail an (Null MX, RFC 7505): eine defensive, statische Origin. Der Versand nutzt bei Öffnung eine getrennte, ausgerichtete Subdomain. Schreiben Sie an hallo@rout.be.",
  "Einwilligungsbedingungen werden hier veröffentlicht, bevor die erste Liste angelegt wird — nicht danach."],
 priv_h="Datenschutz", priv_b=["Diese statische Seite setzt 0 Cookies, lädt 0 externe Anfragen und führt JavaScript nur auf der Inspektor-Seite aus, lokal in Ihrem Browser. Nichts, was Sie dort einfügen, verlässt Ihr Gerät.",
  "Der Webserver, der diese Seite hosten wird, kann Anfragen für Sicherheit und Betrieb protokollieren; die genaue Aufbewahrung steht hier vor dem Start.",
  "Fragen: hallo@rout.be."],
 insp_h="Inspektor — CID-Compiler",
 insp_lead="Fügen Sie Newsletter-HTML ein und kompilieren Sie es mit dem echten Rust-Kernel als WebAssembly in Ihrem Browser. Remote-Bilder werden cid:-Teile; Pixel, Skripte, Handler und Tracking-Parameter werden gestrippt. Nichts verlässt Ihr Gerät.",
 insp_btn="Kompilieren", insp_out="Kompilierte Ausgabe", insp_verdict="Urteil",
 scen_h="Durchgerechnete Beispiele (Urteile vom selben WASM beim Bau berechnet; ohne JavaScript lesbar)",
 scen_names=["Newsletter mit Tracking","Bereits sauber (cid:)","Feindliches HTML"],
 mask_labels={1:"externe Referenz",2:"Tracking-Pixel",4:"Skript",8:"Handler / javascript:-URL",
  16:"Remote-CSS",32:"Tracking-Parameter",64:"Formular / iframe / Meta-Refresh",128:"cid:-Teil behalten",256:"zu groß — abgelehnt"},
 stat_labels=["externe Bilder","cid:-Umschreibungen","Pixel entfernt","Skripte entfernt","Handler entfernt","Parameter gestrippt","Bytes rein","Bytes raus"],
 clean="sauber — nichts zu strippen",
 nf_h="Nicht gefunden", nf_b="Diese Seite existiert nicht. Das Archiv ist klein und statisch; beginnen Sie auf der Startseite.",
 err_h="Serverfehler", err_b="Serverseitig ist etwas fehlgeschlagen. Diese statische Seite hat keinen Kontostand zu verlieren; versuchen Sie es gleich erneut.",
 foot="ROUT / Delplanche · 0 Cookies · 0 externe Anfragen · Pre-Launch, nicht deployt"),
}

CSS = """/* ROUT // POST archive design. Prussian ink-blue #1B365D light / #8FB0E8
   dark, Archiefpapier #F2EFE9 / Obsidiaan #0B0C0D, 0px radius, 1px grid.
   Self-hosted WOFF2 subsets (Noto Serif/Sans, DejaVu Sans Mono). */
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:optional}
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-italic-400.woff2) format('woff2');font-weight:400;font-style:italic;font-display:optional}
@font-face{font-family:'Noto Serif';src:url(fonts/noto-serif-600.woff2) format('woff2');font-weight:600;font-style:normal;font-display:optional}
@font-face{font-family:'Noto Sans';src:url(fonts/noto-sans-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:optional}
@font-face{font-family:'Noto Sans';src:url(fonts/noto-sans-700.woff2) format('woff2');font-weight:700;font-style:normal;font-display:optional}
@font-face{font-family:'DejaVu Sans Mono';src:url(fonts/dejavu-mono-400.woff2) format('woff2');font-weight:400;font-style:normal;font-display:optional}
@font-face{font-family:'DejaVu Sans Mono';src:url(fonts/dejavu-mono-700.woff2) format('woff2');font-weight:700;font-style:normal;font-display:optional}
:root{--bg:#F2EFE9;--fg:#121314;--muted:#5E5B54;--accent:#1B365D;--raised:#FCFBF8;--grid:#D8D3C8;--stamp:#1B365D;color-scheme:light}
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
.wordmark .post{color:var(--accent)}.wordmark .eu{color:var(--muted)}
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
.stamp{position:absolute;top:14px;right:14px;width:104px;height:104px;border:2px solid var(--stamp);color:var(--stamp);display:flex;align-items:center;justify-content:center;text-align:center;font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:11px;font-weight:700;letter-spacing:.14em;line-height:1.5;transform:rotate(-8deg);padding:10px}
.card.tier1{padding-right:136px}
.tier34{max-width:760px;margin-left:min(72px,8vw);border-left:1px solid var(--grid);padding:10px 0 0 22px;color:var(--muted)}
table{border-collapse:collapse;width:100%;margin:14px 0;font-size:15px}
th,td{border:1px solid var(--grid);padding:9px 12px;text-align:left;vertical-align:top}
th{font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:12px;letter-spacing:.08em;text-transform:uppercase;background:var(--raised)}
.tablewrap{overflow-x:auto}
textarea,input{width:100%;background:var(--raised);color:var(--fg);border:1px solid var(--grid);padding:9px;font:inherit}
textarea{font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:13px}
button{min-height:44px;padding:8px 16px;background:var(--raised);color:var(--fg);border:1px solid var(--grid);font:inherit;cursor:pointer;text-align:left}
button[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);font-weight:700}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.scenarios{display:grid;gap:0;margin:18px 0}
.scenario{border:1px solid var(--grid);background:var(--raised);padding:18px 22px;margin-top:-1px}
.scenario h3{font-family:'Noto Serif',Georgia,serif;letter-spacing:-0.025em;line-height:1.06;margin:6px 0 10px;font-size:21px}
.scenario pre,.outbox{white-space:pre-wrap;overflow-wrap:anywhere;font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-size:13px;border:1px solid var(--grid);padding:12px;background:var(--bg)}
.verdict{font-family:'DejaVu Sans Mono',ui-monospace,Menlo,Consolas,monospace;font-weight:700;overflow-wrap:anywhere}
.verdict.pass{color:var(--stamp)}.verdict.fail{color:var(--accent)}
.scen-btns{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}
@media(max-width:560px){header,main,footer{padding:18px}.card.tier1{padding-right:22px;padding-top:118px}.stamp{top:12px;right:auto;left:22px}.card.tier2,.tier34{margin-left:0}}
@media(prefers-color-scheme:dark){:root{--bg:#0B0C0D;--fg:#F2EFE9;--muted:#B8B2A6;--accent:#8FB0E8;--raised:#121314;--grid:#23262A;--stamp:#8FB0E8;color-scheme:dark}header img{filter:invert(1)}}
:root:has(#theme-toggle:checked){--bg:#0B0C0D;--fg:#F2EFE9;--muted:#B8B2A6;--accent:#8FB0E8;--raised:#121314;--grid:#23262A;--stamp:#8FB0E8;color-scheme:dark}
:root:has(#theme-toggle:checked) header img{filter:invert(1)}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
@media(forced-colors:active){*{forced-color-adjust:auto}a{color:LinkText}button,textarea,input,.card,.scenario{border:1px solid ButtonText}.stamp{border-color:ButtonText;color:ButtonText}:focus-visible{outline:3px solid Highlight}}
@media print{header nav,.theme,.langs,.scen-btns{display:none}body{background:#fff;color:#000}header,main,footer{max-width:none;padding:0 0 16px}a{color:#000;text-decoration:none}a[href^="http"]::after{content:" (" attr(href) ")"}.card,.scenario{background:#fff}section{break-inside:avoid}}
"""

JS_TEMPLATE = """// ROUT // POST Inspector glue. All compilation happens in the Rust WASM
// kernel; this file only moves bytes and renders results. The WASM is
// fetched same-origin and verified against its embedded SHA-384 before
// instantiation (fail-closed). Nothing typed here leaves the device.
"use strict";
const WASM_SRI = "__WASM_SRI__";
const LABELS = JSON.parse(document.getElementById("inspector-labels").textContent);
let kernel = null;
async function loadKernel() {
  if (kernel) return kernel;
  const resp = await fetch("../assets/inspector.wasm");
  if (!resp.ok) throw new Error("wasm fetch " + resp.status);
  const bytes = await resp.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-384", bytes);
  const got = "sha384-" + btoa(String.fromCharCode(...new Uint8Array(digest)));
  if (got !== WASM_SRI) throw new Error("wasm integrity mismatch");
  const { instance } = await WebAssembly.instantiate(bytes, {});
  kernel = instance.exports;
  return kernel;
}
function verdictText(mask) {
  const parts = [];
  for (const bit of [1,2,4,8,16,32,64,128,256]) if (mask & bit) parts.push(LABELS.mask[bit]);
  return LABELS.maskWord + " " + mask + ": " + (parts.length ? parts.join(" · ") : LABELS.clean);
}
async function compileHtml(htmlText) {
  const e = await loadKernel();
  const enc = new TextEncoder().encode(htmlText);
  if (enc.length > e.input_cap()) {
    return { mask: e.compile(enc.length), out: "", stats: [0,0,0,0,0,0,enc.length,0] };
  }
  new Uint8Array(e.memory.buffer, e.input_ptr(), enc.length).set(enc);
  const mask = e.compile(enc.length);
  const out = new TextDecoder().decode(new Uint8Array(e.memory.buffer, e.output_ptr(), e.output_len()));
  const stats = [0,1,2,3,4,5,6,7].map(i => e.stat(i));
  return { mask, out, stats };
}
function render(result) {
  document.getElementById("compile-verdict").textContent = verdictText(result.mask);
  document.getElementById("compile-output").textContent = result.out;
  document.getElementById("compile-stats").textContent =
    result.stats.map((v, i) => LABELS.stats[i] + ": " + v).join(" · ");
}
document.getElementById("compile-btn").addEventListener("click", async () => {
  render(await compileHtml(document.getElementById("compile-input").value));
});
for (const btn of document.querySelectorAll("[data-sample]")) {
  btn.addEventListener("click", async () => {
    const src = document.getElementById("sample-" + btn.dataset.sample).textContent;
    document.getElementById("compile-input").value = src;
    render(await compileHtml(src));
  });
}
"""

def build_wasm():
    env = dict(os.environ, PATH=str(pathlib.Path.home() / ".cargo/bin") + ":" + os.environ["PATH"])
    subprocess.run(["cargo", "build", "--release", "--target", "wasm32-unknown-unknown", "--offline"],
                   cwd=ROOT / "wasm", env=env, check=True, capture_output=True, text=True)
    return (ROOT / "wasm/target/wasm32-unknown-unknown/release/routpost_inspector.wasm").read_bytes()

def scenario_verdicts(wasm_bytes, samples=SAMPLES):
    """Run the real WASM under node to compute static verdicts for samples."""
    script = """
const fs=require('fs');const b=fs.readFileSync(process.argv[1]);
const samples=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
WebAssembly.instantiate(b,{}).then(({instance})=>{const e=instance.exports;const out=[];
for(const s of samples){const enc=new TextEncoder().encode(s);
new Uint8Array(e.memory.buffer,e.input_ptr(),enc.length).set(enc);
const mask=e.compile(enc.length);
out.push({mask,stats:[0,1,2,3,4,5,6,7].map(i=>e.stat(i)),
compiled:new TextDecoder().decode(new Uint8Array(e.memory.buffer,e.output_ptr(),e.output_len()))});}
console.log(JSON.stringify(out));});"""
    tmp = ROOT / "dist" / ".samples.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps([s for _, s in samples]))
    wasm_tmp = ROOT / "dist" / ".inspector.wasm"
    wasm_tmp.write_bytes(wasm_bytes)
    r = subprocess.run(["node", "-e", script, str(wasm_tmp), str(tmp)],
                       capture_output=True, text=True, check=True)
    tmp.unlink(); wasm_tmp.unlink()
    return json.loads(r.stdout)

def verdict_line(c, v):
    parts = [c["mask_labels"][b] for b in (1,2,4,8,16,32,64,128,256) if v["mask"] & b]
    return f'{c["mask_word"]} {v["mask"]}: ' + (" · ".join(parts) if parts else c["clean"])

def og_png():
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1200, 630), (242, 239, 233))
    d = ImageDraw.Draw(img)
    serif = "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf"
    mono = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
    d.rectangle([48, 48, 1152, 582], outline=(216, 211, 200), width=2)
    d.text((96, 120), "rout", font=ImageFont.truetype(serif, 92), fill=(18, 19, 20))
    w = d.textlength("rout", font=ImageFont.truetype(serif, 92))
    d.text((96 + w, 120), "post", font=ImageFont.truetype(serif, 92), fill=(27, 54, 93))
    w2 = d.textlength("routpost", font=ImageFont.truetype(serif, 92))
    d.text((96 + w2, 120), ".eu", font=ImageFont.truetype(serif, 92), fill=(94, 91, 84))
    d.text((96, 270), "Newsletters with proof of consent", font=ImageFont.truetype(serif, 54), fill=(18, 19, 20))
    d.text((96, 360), "No proof, no send. No tracking pixels.", font=ImageFont.truetype(mono, 30), fill=(27, 54, 93))
    d.rectangle([880, 380, 1064, 564], outline=(27, 54, 93), width=4)
    d.multiline_text((972, 472), "ROUT·EU\nCONSENT\nSIGNED", font=ImageFont.truetype(mono, 26),
                     fill=(27, 54, 93), anchor="mm", align="center", spacing=10)
    d.text((96, 520), "ROUT // POST · ROUT / Delplanche", font=ImageFont.truetype(mono, 24), fill=(94, 91, 84))
    buf = io.BytesIO(); img.save(buf, "PNG", optimize=True)
    return buf.getvalue()

def page(lang, name, title, desc, body, css_sri, js_sri=None):
    c = C[lang]
    # SEO/GEO (Tier-SSS audit 2026-12-30): unique titles across locales and
    # meta descriptions within SERP length, cut at a sentence boundary.
    if lang != "en" and not title.endswith(f"({lang.upper()})"):
        title = f"{title} ({lang.upper()})"
    if len(desc) > 190:
        cut = max(desc.rfind(". ", 0, 190), desc.rfind(" — ", 0, 190))
        desc = desc[:cut + 1] if cut > 80 else desc[:187].rsplit(" ", 1)[0] + "…"
    rel = "../" if lang != "en" else ""
    nav = "".join(f'<a href="{rel}{prefix(lang)}{p}.html">{esc(c[k])}</a>'
                  for p, k in [("architecture","arch"),("security","sec"),("legal","legal"),
                               ("privacy","privacy"),("inspector","inspector")])
    nav = f'<a href="{rel}{prefix(lang)}">{esc(c["home"])}</a>' + nav
    langs = "".join(f'<a href="{rel}{prefix(l)}{"" if name=="index" else name+".html"}" hreflang="{l}" lang="{l}">{l}</a>'
                    for l in LANGS)
    hreflang = "".join(f'<link rel="alternate" hreflang="{l}" href="{url(l, name)}">' for l in LANGS)
    hreflang += f'<link rel="alternate" hreflang="x-default" href="{url("en", name)}">'
    ld = {"@context":"https://schema.org","@type":"WebPage","name":title,"description":desc,
          "url":url(lang,name),"inLanguage":lang,
          "isPartOf":{"@type":"WebSite","name":"ROUT // POST","url":"https://routpost.eu/"},
          "publisher":{"@type":"Organization","@id":"https://rout.be/#org","name":"ROUT"}}
    script = f'<script src="{rel}assets/inspector.js" integrity="{js_sri}" defer></script>' if js_sri else ""
    MD_TWINS[prefix(lang) + name + ".md"] = md_twin(lang, name, title, desc, body)
    og_rel = preview_rel(lang, name)
    oe = DISCOVERY / "oembed" / f"{lang}-{name}.json"
    oe_link = (f'<link rel="alternate" type="application/json+oembed" href="{rel}oembed/{lang}-{name}.json" title="oEmbed">\n' if oe.exists() else "")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{url(lang,name)}">
{hreflang}
<meta property="og:type" content="website">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{url(lang,name)}">
<meta property="og:image" content="https://routpost.eu/{og_rel}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="https://routpost.eu/{og_rel}">
<meta name="twitter:label1" content="Product"><meta name="twitter:data1" content="routpost.eu">
<meta name="twitter:label2" content="Tracking"><meta name="twitter:data2" content="none">
<meta name="fediverse:creator" content="@rout@rout.be">
<meta name="robots" content="max-image-preview:large">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F5F2EB">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0B0C0D">
<link rel="alternate" type="text/markdown" href="{rel}{prefix(lang)}{name}.md" title="Markdown">
{oe_link}<link rel="icon" href="{rel}assets/icon.svg" type="image/svg+xml">
<link rel="icon" href="{rel}assets/favicon.ico" sizes="32x32">
<link rel="apple-touch-icon" href="{rel}assets/apple-touch-icon.png">
<link rel="me" href="https://rout.be/">
<link rel="manifest" href="{rel}manifest.webmanifest">
<link rel="preload" href="{rel}assets/fonts/noto-serif-600.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{rel}assets/fonts/noto-serif-italic-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{rel}assets/fonts/noto-sans-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{rel}assets/fonts/dejavu-mono-700.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{rel}assets/site.css" integrity="{css_sri}">
<link rel="stylesheet" href="{rel}assets/chrome.css" integrity="{CHROME_SRI}">
<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>
{script}
</head>
<body>
<header><a class="brand" href="{rel}{prefix(lang)}"><img src="{rel}assets/rout-logo.svg" alt="ROUT" width="36" height="36"><span class="wordmark">rout<span class="post">post</span><span class="eu">.eu</span></span></a>
<nav>{nav}</nav>
<span class="langs" aria-label="{esc(c["lang_label"])}">{langs}</span>
<label class="theme"><input type="checkbox" id="theme-toggle"> {esc(c["dark"])}</label></header>
<main>
{body}
</main>
<footer>{esc(c["foot"])}<br>{esc(c["js"])}<br>{esc(c["status"])}</footer>
</body>
</html>
"""

def sections(items):
    out = []
    for i, (h, p, bullets) in enumerate(items, 1):
        lis = "".join(f"<li>{esc(b)}</li>" for b in bullets)
        out.append(f'<section><span class="idx">{i:02d}//</span><h2>{esc(h)}</h2><p>{esc(p)}</p>'
                   + (f"<ul>{lis}</ul>" if lis else "") + "</section>")
    return "\n".join(out)

def build_once(dist):
    wasm = build_wasm()
    verdicts = {lang: scenario_verdicts(wasm, SAMPLES_BY_LANG[lang]) for lang in LANGS}
    css = CSS.encode()
    js = JS_TEMPLATE.replace("__WASM_SRI__", sri(wasm)).encode()
    css_sri, js_sri = sri(css), sri(js)
    files = {}
    def put(path, data):
        files[path] = data if isinstance(data, bytes) else data.encode()

    # reused real assets from routmail dist (rabbit logo/BIMI/fonts/icons)
    reused = {}
    for name in ["assets/rout-logo.svg", "assets/icon-192.png", "assets/icon-512.png",
                 "assets/apple-touch-icon.png", "favicon.ico",
                 "assets/fonts/LICENSE.txt"] + \
                [f"assets/fonts/{p.name}" for p in sorted((MAIL_DIST/"assets/fonts").glob("*.woff2"))]:
        data = (MAIL_DIST / name).read_bytes()
        reused[name] = sha256(data)
        put(name, data)
    bimi = (MAIL_DIST / "assets/bimi.svg").read_text().replace(
        "<title>ROUT Mail</title>", "<title>ROUT Post</title>")
    reused["assets/bimi.svg (retitled ROUT Post)"] = sha256((MAIL_DIST/"assets/bimi.svg").read_bytes())
    put("assets/bimi.svg", bimi)
    put("assets/site.css", css)
    put("assets/inspector.js", js)
    put("assets/inspector.wasm", wasm)
    put("assets/og-1200x630.png", og_png())
    # discovery integration (Draft #382): icon matrix, per-page OG/square
    # previews, chrome.css, brand-facts, oEmbed, diagrams
    for f in sorted(DISCOVERY.rglob("*")):
        if f.is_file():
            rel = str(f.relative_to(DISCOVERY))
            if rel == "assets/bimi.svg":
                put(rel, f.read_text().replace("<title>ROUT routpost</title>",
                                               "<title>ROUT Post</title>"))
            elif rel != "manifest.webmanifest":
                put(rel, f.read_bytes())
    for f in sorted((ROOT / "discovery/diagrams").glob("*")):
        put(f"assets/diagrams/{f.name}", f.read_bytes())
    put("assets/design-tokens.json", json.dumps({
        "color": {"archive": {"paper": {"value": "#F2EFE9"}, "gridLight": {"value": "#D8D3C8"}},
                  "obsidian": {"bg": {"value": "#0B0C0D"}, "gridDark": {"value": "#23262A"},
                               "post": {"value": "#8FB0E8"}}},
        "routpost": {"prussianLight": "#1B365D", "prussianDark": "#8FB0E8",
                     "ink": "#121314", "stone": "#5E5B54", "radius": "0px"}},
        indent=2, sort_keys=True) + "\n")

    for lang in LANGS:
        c = C[lang]
        # home
        body = f"""<h1>{esc(c["h1a"])}<em>{esc(c["h1em"])}</em>{esc(c["h1b"])}</h1>
<p class="lead">{esc(c["lead"])}</p>
<ul>{''.join(f'<li>{esc(b)}</li>' for b in c["bullets"])}</ul>
<div class="hero">
<div class="card tier1"><span class="idx">01// {esc(c["card1"])}</span>
<div class="stamp">{c["stamp"]}</div>
<p class="addr">{esc(c["signed_line"])}</p><p>{esc(c["card1n"])}</p></div>
<div class="card tier2"><span class="idx">02// {esc(c["card2"])}</span>
<p class="addr">cid:cover@routpost.eu</p><p>{esc(c["card2n"])}</p></div>
<p class="tier34">{esc(c["cardnote"])}</p>
</div>
<p><a href="{'../' if lang!='en' else ''}{prefix(lang)}architecture.html">{esc(c["explore"])}</a> ·
<a href="{'../' if lang!='en' else ''}{prefix(lang)}security.html">{esc(c["explore2"])}</a> ·
<a href="https://rout.be/auth/sign-in">{esc(c["signup"])}</a></p>"""
        put(prefix(lang) + "index.html", page(lang, "index", c["title"], c["desc"], body, css_sri))
        # architecture
        body = f'<h1>{esc(c["arch_h"])}</h1><p class="lead">{esc(c["arch_lead"])}</p>' + sections(c["arch_secs"])
        put(prefix(lang) + "architecture.html",
            page(lang, "architecture", c["arch_h"] + " — ROUT // POST", c["arch_lead"], body, css_sri))
        # security
        rows = "".join(f"<tr><td class=\"mono\">{esc(a)}</td><td>{esc(b)}</td><td>{esc(s)}</td></tr>"
                       for a, b, s in c["rfc"])
        table = (f'<div class="tablewrap"><table><tr>' +
                 "".join(f"<th>{esc(h)}</th>" for h in c["rfc_h"]) + f"</tr>{rows}</table></div>")
        body = (f'<h1>{esc(c["sec_h"])}</h1><p class="lead">{esc(c["sec_lead"])}</p>'
                + sections(c["sec_secs"]) + table)
        put(prefix(lang) + "security.html",
            page(lang, "security", c["sec_h"] + " — ROUT // POST", c["sec_lead"], body, css_sri))
        # legal / privacy
        for name, h, paras in [("legal", c["legal_h"], c["legal_b"]),
                               ("privacy", c["priv_h"], c["priv_b"])]:
            body = f"<h1>{esc(h)}</h1>" + "".join(f"<p>{esc(p)}</p>" for p in paras)
            put(prefix(lang) + name + ".html",
                page(lang, name, h + " — ROUT // POST", paras[0], body, css_sri))
        # inspector
        scen = []
        for idx, ((sid, sample), v) in enumerate(zip(SAMPLES_BY_LANG[lang], verdicts[lang])):
            stats = " · ".join(f'{c["stat_labels"][i]}: {v["stats"][i]}' for i in range(8))
            scen.append(f"""<div class="scenario" data-scenario="{sid}"><span class="idx">{idx+1:02d}//</span>
<h3>{esc(c["scen_names"][idx])}</h3>
<pre id="sample-{sid}">{esc(sample)}</pre>
<p class="verdict {'pass' if v['mask'] in (0,128) else 'fail'}">{esc(c["insp_verdict"])}: {esc(verdict_line(c, v))}</p>
<p class="mono">{esc(stats)}</p>
<p>{esc(c["insp_out"])}:</p><pre>{esc(v["compiled"])}</pre></div>""")
        labels = {"mask": {str(k): v for k, v in c["mask_labels"].items()},
                  "stats": c["stat_labels"], "clean": c["clean"], "maskWord": c["mask_word"]}
        body = f"""<h1>{esc(c["insp_h"])}</h1>
<p class="lead">{esc(c["insp_lead"])}</p>
<p class="mono">inspector.wasm {len(wasm)} B · sha256 {sha256(wasm)}<br>{sri(wasm)}</p>
<label for="compile-input">HTML</label>
<textarea id="compile-input" rows="8">{esc(SAMPLES_BY_LANG[lang][0][1])}</textarea>
<div class="scen-btns"><button id="compile-btn" type="button">{esc(c["insp_btn"])}</button>
{''.join(f'<button type="button" data-sample="{sid}">{esc(c["scen_names"][i])}</button>' for i, (sid, _) in enumerate(SAMPLES_BY_LANG[lang]))}</div>
<p class="verdict" id="compile-verdict"></p>
<p class="mono" id="compile-stats"></p>
<p>{esc(c["insp_out"])}:</p><pre class="outbox" id="compile-output"></pre>
<script type="application/json" id="inspector-labels">{json.dumps(labels, ensure_ascii=False)}</script>
<section><h2>{esc(c["scen_h"])}</h2><div class="scenarios">{''.join(scen)}</div></section>"""
        put(prefix(lang) + "inspector.html",
            page(lang, "inspector", c["insp_h"] + " — ROUT // POST", c["insp_lead"], body, css_sri, js_sri))
        # 404 / 50x
        for name, h, b in [("404", c["nf_h"], c["nf_b"]), ("50x", c["err_h"], c["err_b"])]:
            body = f'<span class="idx">{name}//</span><h1>{esc(h)}</h1><p class="lead">{esc(b)}</p>'
            put(prefix(lang) + name + ".html",
                page(lang, name, h + " — ROUT // POST", b, body, css_sri))

    for rel, data in sorted(MD_TWINS.items()):
        put(rel, data)
    put(".well-known/security.txt",
        "Contact: mailto:hallo@rout.be\n"
        "Expires: 2027-06-30T00:00:00.000Z\n"
        "Preferred-Languages: en, nl, fr, de\n"
        "Canonical: https://routpost.eu/.well-known/security.txt\n"
        "Policy: https://routpost.eu/security.html\n")
    man = json.loads((DISCOVERY / "manifest.webmanifest").read_text())
    man["name"] = "ROUT // POST"; man["short_name"] = "ROUT POST"
    man["background_color"] = "#F2EFE9"
    put("manifest.webmanifest", json.dumps(man, indent=2) + "\n")
    put("robots.txt", "User-agent: *\nAllow: /\nSitemap: https://routpost.eu/sitemap.xml\n")
    sm = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
          'xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for lang in LANGS:
        for name in SITEMAP_PAGES:
            alt = "".join(f'<xhtml:link rel="alternate" hreflang="{l}" href="{url(l, name)}"/>'
                          for l in LANGS)
            alt += f'<xhtml:link rel="alternate" hreflang="x-default" href="{url("en", name)}"/>'
            sm.append(f"<url><loc>{url(lang, name)}</loc>{alt}</url>")
    sm.append("</urlset>")
    put("sitemap.xml", "\n".join(sm) + "\n")
    put("llms.txt", "# ROUT // POST\n\n> Newsletters with proof of consent. No proof, no send. "
        "No tracking pixels: a CID compiler rewrites every message before it leaves. "
        "Pre-launch; this static site is not deployed yet. Publisher: ROUT / Delplanche. "
        "Contact: hallo@rout.be (routpost.eu itself accepts no mail, Null MX RFC 7505).\n\n"
        + "".join(f"- [{C['en'][k]}]({url('en', p)})\n" for p, k in
                  [("index","home"),("architecture","arch"),("security","sec"),
                   ("legal","legal"),("privacy","privacy"),("inspector","inspector")]))
    put("llms-full.txt", "# ROUT // POST — full text (en/nl/fr/de)\n\n" + "\n\n".join(
        f"# [{lang}]\n\n" + C[lang]["lead"] + "\n\n" +
        "\n\n".join(f"## {h}\n{p}" for h, p, _ in C[lang]["arch_secs"] + C[lang]["sec_secs"])
        for lang in LANGS) + "\n")
    put("security-status.json", json.dumps({
        "product": "ROUT // POST", "origin": "https://routpost.eu", "status": "pre-launch",
        "deployed": False, "artifact_signing": "pre-fase0-unsigned",
        "mail_acceptance": "Null MX (RFC 7505) design target; contact hallo@rout.be",
        "inspector_wasm": {"bytes": len(wasm), "sha256": sha256(wasm), "sri": sri(wasm)},
        "publisher": "ROUT / Delplanche"}, indent=2, sort_keys=True) + "\n")
    put("sri.json", json.dumps({"assets/site.css": css_sri, "assets/chrome.css": CHROME_SRI,
                                "assets/inspector.js": js_sri,
                                "assets/inspector.wasm": sri(wasm)}, indent=2, sort_keys=True) + "\n")
    put("provenance.json", json.dumps({
        "builder": "site/tools/build.py", "epoch": EPOCH, "publisher": "ROUT / Delplanche",
        "reused_from_routmail_dist_sha256": reused,
        "wasm": {"source": "site/wasm/src/lib.rs", "target": "wasm32-unknown-unknown",
                 "bytes": len(wasm), "sha256": sha256(wasm)},
        "scenario_verdicts_computed_by_wasm_under_node": verdicts},
        indent=2, sort_keys=True) + "\n")
    put("verify-live.sh", """#!/bin/sh
# ROUT // POST live checks. Run only after a deploy GO. ROUT / Delplanche.
set -eu
for u in https://routpost.eu/ https://routpost.eu/nl/ https://routpost.eu/fr/ https://routpost.eu/de/ \\
  https://routpost.eu/architecture.html https://routpost.eu/security.html \\
  https://routpost.eu/inspector.html https://routpost.eu/.well-known/security.txt; do
  echo "== $u"; curl -sSI "$u" | head -n 5
done
echo "== DNS (expect Null MX: MX 0 . , SPF -all, DMARC p=reject)"
dig +short MX routpost.eu; dig +short TXT routpost.eu; dig +short TXT _dmarc.routpost.eu
""")

    # precompress text-like files
    for path in list(files):
        if path.endswith((".html", ".md", ".css", ".js", ".json", ".txt", ".xml", ".svg",
                          ".webmanifest", ".sh")):
            data = files[path]
            import brotli
            files[path + ".br"] = brotli.compress(data, quality=11)
            buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", compresslevel=9, mtime=EPOCH,
                               fileobj=buf) as gz:
                gz.write(data)
            files[path + ".gz"] = buf.getvalue()

    manifest = "".join(f"{sha256(files[p])}  {p}\n" for p in sorted(files))
    files["MANIFEST.sha256"] = manifest.encode()

    if dist.exists():
        shutil.rmtree(dist)
    for path, data in files.items():
        dest = dist / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        os.utime(dest, (EPOCH, EPOCH))
    return files, wasm, verdicts

def main():
    files, wasm, verdicts = build_once(DIST)
    # reproducible double-build: rebuild to temp and compare manifest
    tmp = ROOT / "dist" / ".routpost-eu-check"
    files2, _, _ = build_once(tmp)
    same = files["MANIFEST.sha256"] == files2["MANIFEST.sha256"]
    shutil.rmtree(tmp)
    if not same:
        print("FAIL double-build manifest differs"); sys.exit(1)
    # deterministic tar.zst
    tar_path = ROOT / "dist" / "routpost-eu.tar.zst"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path in sorted(files):
            info = tarfile.TarInfo("routpost-eu/" + path)
            info.size = len(files[path]); info.mtime = EPOCH; info.mode = 0o644
            tar.addfile(info, io.BytesIO(files[path]))
    subprocess.run(["zstd", "-q", "-f", "-19", "-o", str(tar_path)],
                   input=buf.getvalue(), check=True)
    pages = sum(1 for p in files if p.endswith(".html"))
    print(f"pages={pages} files={len(files)} bytes={sum(len(v) for v in files.values())}")
    print(f"wasm={len(wasm)}B sha256={sha256(wasm)}")
    print("scenario masks:", {lang: [v["mask"] for v in verdicts[lang]] for lang in LANGS})
    print(f"manifest sha256={sha256(files['MANIFEST.sha256'])} entries={len(files)-1}")
    print(f"tar.zst {tar_path.stat().st_size}B sha256={sha256(tar_path.read_bytes())}")
    print("double-build identical: PASS")

if __name__ == "__main__":
    main()
