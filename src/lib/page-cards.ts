import type { Locale } from "@/shared/i18n";
import { SITE_ORIGIN } from "@/lib/site";
import { ogLocale } from "@/lib/social-meta";

/**
 * Unieke deel-kaart per publieke pagina: eigen afbeelding, kaderkleur
 * (`theme-color`, o.a. de rand in Discord) en tekst in elke taal.
 * Afbeeldingen lopen via `/brand/og/*` → interne Scaleway-bucket.
 */
export type PageKey = "home" | "about" | "explore" | "privacy" | "press" | "contact" | "terms" | "sovereignty";

type Text = { title: string; description: string; alt: string };

interface PageCard {
  path: string;
  image: string;
  themeColor: string;
  text: Record<Locale, Text>;
}

export const PAGE_CARDS: Record<PageKey, PageCard> = {
  home: {
    path: "/",
    image: "home.jpg",
    themeColor: "#C9A84C",
    text: {
      nl: { title: "ROUT — Eén identiteit voor alles wat je deelt", description: "Profielhub, QR-codes, korte links, anonieme vragen en je ROUT-kaart in Wallet. Zonder trackers, op Europese servers en met jouw eigen regels.", alt: "Goudkleurige QR-code met het ROUT-konijn" },
      en: { title: "ROUT — One identity for everything you share", description: "Profile hub, QR codes, short links, anonymous questions and your ROUT card in Wallet. No trackers, on European servers and on your own terms.", alt: "Gold QR code with the ROUT rabbit" },
      fr: { title: "ROUT — Une identité pour tout ce que vous partagez", description: "Profil, QR codes, liens courts, questions anonymes et votre carte ROUT dans Wallet. Sans traqueurs, hébergé en Europe et selon vos propres règles.", alt: "QR code doré avec le lapin ROUT" },
      de: { title: "ROUT — Eine Identität für alles, was du teilst", description: "Profil-Hub, QR-Codes, Kurzlinks, anonyme Fragen und deine ROUT-Karte im Wallet. Ohne Tracker, auf europäischen Servern und nach deinen Regeln.", alt: "Goldener QR-Code mit dem ROUT-Hasen" },
    },
  },
  about: {
    path: "/about",
    image: "about.jpg",
    themeColor: "#F4EFE3",
    text: {
      nl: { title: "Over ROUT — Gebouwd in Europa. Van jou.", description: "Ons manifest: Europese infrastructuur, nul trackers, privacy eerst en een digitale identiteit die je zelf bezit. Lees waarom en hoe we ROUT bouwen.", alt: "Manifest: Built in Europe. Owned by you." },
      en: { title: "About ROUT — Built in Europe. Owned by you.", description: "Our manifesto: European infrastructure, zero trackers, privacy first and a digital identity you truly own. Read why and how we build ROUT.", alt: "Manifesto: Built in Europe. Owned by you." },
      fr: { title: "À propos de ROUT — Construit en Europe. À vous.", description: "Notre manifeste : infrastructure européenne, zéro traqueur, la vie privée d'abord et une identité numérique à vous. Pourquoi et comment ROUT.", alt: "Manifeste : Built in Europe. Owned by you." },
      de: { title: "Über ROUT — Gebaut in Europa. Gehört dir.", description: "Unser Manifest: europäische Infrastruktur, null Tracker, Privatsphäre zuerst und eine digitale Identität, die dir gehört. Warum und wie ROUT entsteht.", alt: "Manifest: Built in Europe. Owned by you." },
    },
  },
  explore: {
    path: "/explore",
    image: "explore.jpg",
    themeColor: "#41DB97",
    text: {
      nl: { title: "Ontdek — Echte profielen, echte mensen | ROUT", description: "Ontdek publieke profielen van echte mensen en organisaties op ROUT, met zichtbare verificatie. Zonder trackers en zonder advertenties tussen de profielen.", alt: "Collage van kleurrijke ROUT-profielen" },
      en: { title: "Explore — Real profiles, real people | ROUT", description: "Discover public profiles of real people and organisations on ROUT, with visible verification. No trackers and no advertising between the profiles.", alt: "Collage of colourful ROUT profiles" },
      fr: { title: "Découvrir — De vrais profils, de vraies personnes | ROUT", description: "Découvrez les profils publics de vraies personnes et organisations sur ROUT, avec une vérification visible. Sans traqueurs ni publicité entre les profils.", alt: "Collage de profils ROUT colorés" },
      de: { title: "Entdecken — Echte Profile, echte Menschen | ROUT", description: "Entdecke öffentliche Profile echter Menschen und Organisationen auf ROUT, mit sichtbarer Verifizierung. Ohne Tracker und ohne Werbung dazwischen.", alt: "Collage bunter ROUT-Profile" },
    },
  },
  privacy: {
    path: "/privacy",
    image: "privacy.jpg",
    themeColor: "#7026E1",
    text: {
      nl: { title: "Privacybeleid — Jouw data blijft van jou | ROUT", description: "Welke gegevens ROUT verwerkt, waarom, hoe lang we ze bewaren en welke rechten je hebt. Zonder trackers, advertenties of verkoop van jouw gegevens.", alt: "Groen slot op paarse achtergrond" },
      en: { title: "Privacy policy — Your data stays yours | ROUT", description: "Which data ROUT processes, why, how long we keep it and which rights you have. No trackers, no advertising and no sale of your personal data.", alt: "Green padlock on a violet background" },
      fr: { title: "Confidentialité — Vos données restent à vous | ROUT", description: "Les données que ROUT traite, pourquoi, combien de temps et quels sont vos droits. Sans traqueurs, sans publicité et sans vente de vos données.", alt: "Cadenas vert sur fond violet" },
      de: { title: "Datenschutz — Deine Daten bleiben deine | ROUT", description: "Welche Daten ROUT verarbeitet, warum, wie lange wir sie speichern und welche Rechte du hast. Ohne Tracker, ohne Werbung und ohne Datenverkauf.", alt: "Grünes Schloss auf violettem Hintergrund" },
    },
  },
  press: {
    path: "/press",
    image: "press.jpg",
    themeColor: "#131211",
    text: {
      nl: { title: "Pers & merkkit | ROUT", description: "Perskit van ROUT: samenvatting in drie zinnen, feitenblad, beeldmateriaal en richtlijnen, plus het perscontact press@rout.be in Brussel voor vragen.", alt: "ROUT-konijn op donker, licht en transparant" },
      en: { title: "Press & brand kit | ROUT", description: "ROUT press kit: a three-sentence summary, fact sheet, media downloads and guidelines, plus the press contact press@rout.be in Brussels for questions.", alt: "ROUT rabbit on dark, light and transparent" },
      fr: { title: "Presse & kit de marque | ROUT", description: "Kit presse de ROUT : résumé en trois phrases, fiche d'information, visuels et consignes, avec le contact presse press@rout.be à Bruxelles.", alt: "Lapin ROUT sur fond sombre, clair et transparent" },
      de: { title: "Presse & Markenkit | ROUT", description: "Pressemappe von ROUT: Kurzfassung in drei Sätzen, Faktenblatt, Bildmaterial und Richtlinien, dazu der Pressekontakt press@rout.be in Brüssel.", alt: "ROUT-Hase auf dunkel, hell und transparent" },
    },
  },
  contact: {
    path: "/contact",
    image: "contact.jpg",
    themeColor: "#F2725A",
    text: {
      nl: { title: "Contact — Laten we praten | ROUT", description: "Vragen, bugs, eigen infrastructuur of samenwerkingen: neem contact op met ROUT voor support, pers of een beveiligingsmelding. We lezen elk bericht.", alt: "Envelop met tekstballon" },
      en: { title: "Contact — Let's talk | ROUT", description: "Questions, bugs, your own infrastructure or partnerships: contact ROUT for support, press or a security report. We read every single message.", alt: "Envelope with a speech bubble" },
      fr: { title: "Contact — Parlons-en | ROUT", description: "Questions, bugs, votre propre infrastructure ou partenariats : contactez ROUT pour le support, la presse ou la sécurité. Nous lisons chaque message.", alt: "Enveloppe avec une bulle" },
      de: { title: "Kontakt — Lass uns reden | ROUT", description: "Fragen, Bugs, eigene Infrastruktur oder Partnerschaften: Kontaktiere ROUT für Support, Presse oder eine Sicherheitsmeldung. Wir lesen jede Nachricht.", alt: "Briefumschlag mit Sprechblase" },
    },
  },
  terms: {
    path: "/terms",
    image: "terms.jpg",
    themeColor: "#4A6382",
    text: {
      nl: { title: "Algemene voorwaarden — Helder, zonder kleine lettertjes | ROUT", description: "De voorwaarden van ROUT in begrijpelijke taal: je rechten, onze beloften, eerlijk gebruik en betalingen. We verkopen nooit je gegevens aan derden.", alt: "Stapel documenten met vulpen" },
      en: { title: "Terms of service — Clear, no fine print | ROUT", description: "The terms for ROUT in plain language: your rights, our promises, fair use and payments. We never sell your data to anyone, now or in the future.", alt: "Stack of documents with a fountain pen" },
      fr: { title: "Conditions générales — Claires, sans petits caractères | ROUT", description: "Les conditions de ROUT en langage clair : vos droits, nos engagements, l'usage équitable et les paiements. Nous ne vendons jamais vos données.", alt: "Pile de documents et stylo plume" },
      de: { title: "AGB — Klar, ohne Kleingedrucktes | ROUT", description: "Die Bedingungen von ROUT in klarer Sprache: deine Rechte, unsere Zusagen, faire Nutzung und Zahlungen. Wir verkaufen deine Daten niemals.", alt: "Dokumentenstapel mit Füllfeder" },
    },
  },
  sovereignty: {
    path: "/sovereignty",
    image: "sovereignty.jpg",
    themeColor: "#0E1A33",
    text: {
      nl: { title: "Digitale soevereiniteit | ROUT", description: "Waarom ROUT op Europese infrastructuur draait, open source is en je identiteit niet afhankelijk maakt van Amerikaanse platformen of hun regels.", alt: "Europa in lichtpunten op nachtblauw" },
      en: { title: "Digital sovereignty | ROUT", description: "Why ROUT runs on European infrastructure, is open source and never makes your identity depend on American platforms or their changing rules.", alt: "Europe in points of light on navy" },
      fr: { title: "Souveraineté numérique | ROUT", description: "Pourquoi ROUT fonctionne sur une infrastructure européenne, est open source et ne fait jamais dépendre votre identité de plateformes américaines.", alt: "L'Europe en points lumineux sur bleu nuit" },
      de: { title: "Digitale Souveränität | ROUT", description: "Warum ROUT auf europäischer Infrastruktur läuft, Open Source ist und deine Identität nie von amerikanischen Plattformen und ihren Regeln abhängt.", alt: "Europa als Lichtpunkte auf Nachtblau" },
    },
  },
};

/** Eén vaste, in code getekende kaart per pagina per taal (geen rotatie). */
export function pageCardImage(key: PageKey, locale: Locale = "en") {
  return `${SITE_ORIGIN}/brand/og/${key}-${locale}.png?v=3`;
}

/** Volledige `meta` voor de `head()` van een publieke pagina. */
export function pageMeta(key: PageKey, locale: Locale = "en") {
  const card = PAGE_CARDS[key];
  const t = card.text[locale] ?? card.text.en;
  const image = pageCardImage(key, locale);
  const url = `${SITE_ORIGIN}${card.path}`;
  return [
    { title: t.title },
    { name: "description", content: t.description },
    { property: "og:title", content: t.title },
    { property: "og:description", content: t.description },
    { property: "og:type", content: "website" },
    { property: "og:site_name", content: "ROUT" },
    { property: "og:url", content: url },
    { property: "og:locale", content: ogLocale(locale) },
    { property: "og:image", content: image },
    { property: "og:image:width", content: "1200" },
    { property: "og:image:height", content: "630" },
    { property: "og:image:type", content: "image/png" },
    { property: "og:image:alt", content: t.alt },
    { name: "twitter:card", content: "summary_large_image" },
    { name: "twitter:title", content: t.title },
    { name: "twitter:description", content: t.description },
    { name: "twitter:image", content: image },
    { name: "theme-color", content: card.themeColor },
  ];
}
