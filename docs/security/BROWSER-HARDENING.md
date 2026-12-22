# Browser hardening — stand, keuzes en blockers

Live gemeten 2026-12-12 vóór deze wijziging: `script-src 'self'
'unsafe-inline' 'wasm-unsafe-eval' https://js.stripe.com`, COOP
`unsafe-none`, CORP `cross-origin`, frame-ancestors met www/dlp.li,
Referrer-Policy `strict-origin-when-cross-origin`, HSTS zonder preload,
geen X-Frame-Options, www-308 met alleen HSTS, `/.well-known/security.txt`
404.

## Wat deze wijziging afdwingt

- **Strict CSP L3**: per-request nonce (128-bit, `src/lib/csp-nonce.ts`,
  middleware in `src/start.ts` zet `ssr.nonce` op de router) +
  `'strict-dynamic'`. Geen `unsafe-inline`/`unsafe-eval` in script-src.
  Stripe.js wordt door de vertrouwde bundle geïnjecteerd en erft via
  strict-dynamic; de host-allowlist is weg. `'wasm-unsafe-eval'` staat
  nergens op een document: Shiki draait zijn JavaScript-regex-engine
  (`src/components/mdx/CodeBlock.tsx`), dus er is geen main-thread
  WebAssembly om toe te staan. (De oude Oniguruma-engine compileerde
  wasm en highlightte daardoor stilzwijgend nooit op documentatie-
  routes buiten de oude allowlist zoals `/dev/*`.) De crypto-/PoW-
  workers hebben hun eigen beleid op hun script-response.
- **Trusted Types afgedwongen**: `require-trusted-types-for 'script'` met
  precies één policy, `rout-worker` (exact-match createScriptURL-
  allowlist, hieronder) — bewust géén `default`, géén `createHTML` en
  nergens `createScript`, want een identity/catch-all-policy holt
  Trusted Types uit tot schijnveiligheid. De vier vroegere identity-
  policies (`rout-svg/-style/-code/-preview`) zijn verwijderd mét hun
  sinks: QR/frame-SVG rendert als React-elementen via een allowlist-
  parser (`src/components/SvgMarkup.tsx`), dynamische CSS is een
  `<style>`-tekstkind/CSSOM, Shiki rendert uit tokens en de knop-
  preview is React-markup; `src/test/trusted-types-identity-sinks.test.ts`
  bewaakt de nulstand en de compliance-gate eist exact `[rout-worker]`.
  BOOT-script en JSON-LD zijn script-tekst met nonce (head-scripts).
  Library-sinks zijn via bun-patches verwijderd
  (`patches/@radix-ui%2Freact-select@2.4.4.patch`,
  `patches/@tanstack%2Freact-router@1.170.41.patch`,
  `patches/get-nonce@1.0.1.patch`): Radix Select zette zijn
  viewport-CSS via `dangerouslySetInnerHTML` (crash bij elke
  Select-open) en TanStack Router deed hetzelfde voor head
  script/style-assets; beide renderen nu tekstkinderen. Data-scripts
  (JSON-LD) maakt TanStack na hydratie imperatief aan met
  `createElement`+tekstnode, want React DOM creëert een
  `<script>`-element zelf via `div.innerHTML` (geblokkeerd bij
  client-navigatie naar een route met head-scripts, bv. docs →
  gateway). `get-nonce` leest de nonce nu van een bestaand
  script/style-element, zodat react-remove-scroll's geïnjecteerde
  stylesheet (dialog/select) de CSP-nonce draagt in plaats van
  geblokkeerd te worden. De Radix-patch vervangt ook zijn style-attributen
  door de Tailwind-klassen `pointer-events-none`/`sr-only`, en
  `src/components/ui/select.tsx` geeft de CSP-nonce door aan de
  viewport-style. qr-code-styling's `update()` leegt zijn container
  met `innerHTML=""`; QRPreview hermaakt de instance daarom in
  plaats van `update()` aan te roepen.
  De dynamische script-sink van Zod is bij de bron verwijderd door Zod
  globaal op `jitless` te zetten vóór elke parse
  (`src/lib/zod-jitless.ts`, eerste import in `src/router.tsx`).
- **Worker-sink (root cause 2026-12-13)**: de `Worker`-constructor is een
  TrustedScriptURL-sink. Zonder createScriptURL-policy gooide elke
  `new Worker(new URL(...))` een TypeError zodra een worker lui startte —
  pagina-loads bleven schoon, maar de e-mailflow op `/login` brak bij de
  eerste focus (proof-of-work-worker) en opnieuw bij submit
  (crypto-enclave-worker voor de identity-hash), live gemeten in headless
  Chromium: challenge-POST 200, daarna `This document requires
  'TrustedScriptURL' assignment` uit de Altcha- en enclave-chunks, UI
  "Security check could not load. Try again." Geen externe host, geen
  iframe, COEP niet de blokkade (crossOriginIsolated, alles same-origin
  200), backend niet de oorzaak (challenge werd uitgegeven; verify werd
  nooit bereikt). Fix zonder verzwakking: policy `rout-worker` met een
  exact-match allowlist van eigen worker-paden op dezelfde origin
  (`src/lib/trusted-types.ts`), toegepast op enclave-, QR-, physics- en
  pdf.js-workers; `worker-src 'self'` zonder `blob:`.
- **Proof-of-work worker**: de botcontrole is een eigen memory-hard
  Rust/WASM-engine (`wasm/rout-pow`, SHA-384-gepind, reproduceerbaar in
  CI) in een dedicated same-origin worker op het vaste pad
  `/workers/rout-pow.js`, geserveerd door de app met COEP require-corp,
  CORP same-origin en worker-CSP `default-src 'none'; script-src 'self'
  'wasm-unsafe-eval'; connect-src 'none'` — wasm-unsafe-eval bestaat
  alleen in die worker, nooit op een document. Gehashte worker-assets
  krijgen dezelfde isolatie via de Nitro Build Output config. De
  challenge is getekend en gebonden aan origin-host, actieklasse,
  egress-netwerkbucket, adaptieve tier (identiteit-failures +
  egress-velocity) en 300 s TTL; elke signature wordt exact één keer
  verbrand in de database. Het ongebruikte `altcha`-npm-pakket is
  verwijderd; er is geen derde-partij script/iframe/service op auth.
  Privacy Pass (RFC 9576–9578) is bewust uitgesteld:
  `docs/security/privacy-pass-adr.md`.
- **Auth E2E-gate**: `scripts/auth-e2e-chromium.mjs` +
  `.github/workflows/auth-e2e.yml` drijven e-mailflow, passkey-knop en
  OAuth-authorize in echte headless Chromium en falen op elke CSP-/
  Trusted-Types-consolefout; de magic-link-submit wordt in de browser
  onderschept (geen mail, geen database nodig).
- **Framing**: `frame-ancestors 'none'` + `X-Frame-Options: DENY` op
  `/auth`, `/login`, `/settings`, `/studio`, `/admin`, `/console`,
  `/secure`. Publieke profiel-/tippagina's houden `'self'` + `SAMEORIGIN`:
  Studio-preview iframe't ze same-origin
  (`src/components/dashboard/ProfileEditor.tsx`). Cross-host ancestors
  (www, dlp.li) zijn verwijderd; een user-subdomein kan nooit framen.
- **COOP** `same-origin` overal. **CORP** `same-origin`, behalve de
  publieke badge/OG-assetroutes die derden embedden. **Referrer-Policy**
  `no-referrer`. **Permissions-Policy**: alles uit behalve bewezen gebruik
  (clipboard-write, web-share, nfc, publickey-credentials op eigen origin,
  payment alleen self + Stripe, autoplay/fullscreen/encrypted-media/
  picture-in-picture alleen self + de embed-hosts).
- **HSTS** `max-age=63072000; includeSubDomains; preload` op elk
  HTTPS-antwoord, ook 301/308/404/500 (getest). Preload-indiening bij
  hstspreload.org blijft een aparte eigenaarsstap.
- **Fetch Metadata** (`src/lib/fetch-metadata.ts`, poort in
  `src/server.ts`): muterende browser-requests moeten same-origin zijn;
  `same-site` volstaat niet (user-subdomeinen dragen user-content en
  SameSite-cookies rijden mee). Allowlist alleen voor protocollen zonder
  ambient cookies: gesigneerde webhooks, cron-secret, OAuth-token/
  introspect/revoke/userinfo, OID4VCI, OID4VP direct_post, Apple
  form_post-callback, badge-verify, MCP/agent-bearerlanen, reports.
- **Cookies**: `__Host-` op alle sessie/CSRF-cookies, inclusief Better
  Auth (`advanced.cookies`-namen; `useSecureCookies: false` stopt alleen
  de `__Secure-`-prefix, de Secure-attribuut blijft geforceerd) en eigen
  cookies (app-sessie, step-up, card-step-up/unlock, next, tour-draft,
  fedi-pending, bsky-state, link-intent, invite-proof, active-workspace).
  Langlevende cookies hebben een legacy read-fallback; Better
  Auth-sessies niet — **deploy logt bestaande Better Auth-sessies uit**
  (eenmalig opnieuw inloggen). Client-gezette voorkeurscookies
  (taal/UI/sidebar) blijven ongeprefixeerd: geen sessie/CSRF, en
  `__Host-` via document.cookie breekt op http-localhost.
- **Reporting**: eigen `POST /api/public/reports`, zero-leak — alleen
  directive, blocked origin en document-pad zonder query/fragment in één
  logregel; geen IP/UA/cookies, niets opgeslagen, body gecapt op 64 KiB.
- **security.txt** (RFC 9116) op `/.well-known/security.txt`, contact
  hallo@rout.be (bestaande mailbox), expiry 2027-06-12.
- **Self-hosted assets**: fonts waren al eigen (fontsource/public); de
  resvg-wasm voor OG-kaarten kwam van jsDelivr en komt nu uit de eigen
  build met SHA-384-verificatie vóór instantiatie. Externe scripts:
  alleen Stripe.js (dynamisch, SRI onmogelijk omdat Stripe roteert;
  strict-dynamic dekt het; script-URL-sinks zonder benoemde policy falen dicht).
  Eigen assets hebben gehashte bestandsnamen; framework-gegenereerde
  script/link-tags ondersteunen geen SRI-attributen.

## Blockers en residu (eerlijk, niet weggepoetst)

1. **COEP `require-corp` niet overal afgedwongen.** Afgedwongen op
   `/auth`, `/login`, `/secure`. Publieke profielen embedden derde-partij
   frames/media (YouTube, Spotify, SoundCloud, Vimeo, TikTok, Maps,
   Cal.com/Google-agenda, Stripe) en cross-origin afbeeldingen/audio die
   niet allemaal CORP sturen; afdwingen breekt die productfunctie.
   Elders staat COEP report-only met rapportage naar het eigen endpoint,
   zodat per embed-host gemeten wordt wat eerst geproxied of CORP-clean
   moet worden.
2. **security.txt nog niet PGP-clearsigned.** Er bestaat geen gepubliceerde
   ROUT-PGP-sleutel en een sleutel wordt nooit in code verzonnen.
   Eigenaarsstap: offline een security-sleutel genereren (privésleutel
   offline/split-custody, nooit in repo of env), publieke sleutel
   publiceren (bv. `https://rout.be/.well-known/pgp-key.txt`), dan de
   exacte body clearsignen en een `Encryption:`-veld toevoegen.
3. **www-308 op platformniveau.** De app-308 (trailing slash, tracking,
   http→https op rout.be) draagt alle headers. De www→apex-redirect kan
   door Vercel-domeinconfiguratie vóór de app gebeuren; de Nitro Build Output config
   (`scripts/nitro-target.ts`) zet headers voor host www, maar als de domein-redirect die omzeilt,
   moet de redirect in Vercel-instellingen worden vervangen door een
   vercel.json-redirect of de headers daar worden bevestigd. Live te
   verifiëren na deploy.
4. **`style-src-attr 'none'` app-breed — geen style-attributen meer,
   ook niet als hash-uitzondering.** `style-src`/`style-src-elem` zijn
   `'self'` + per-request nonce overal. Dynamische styles (kleuren,
   posities en afmetingen uit user-data; 285 `style={{`-sites op
   2026-12-13, 397 `style={`-sites in totaal) lopen via `DynStyle`
   (`src/components/DynStyle.tsx`): SSR/no-JS krijgt een nonce'd scoped
   `<style>`-element met gegenereerde class (eerste paint identiek,
   geen FOUC), na hydration en bij client-mounts landen dezelfde
   declaraties via CSSOM in een layout-effect/ref-callback vóór paint
   en verdwijnt het style-element — een client-gerenderd style-element
   kan de per-request nonce niet dragen en zou door `style-src-elem`
   geblokkeerd worden. In Chromium gemeten: style-attribuut in HTML,
   `setAttribute('style')` en innerHTML-style worden geblokkeerd;
   CSSOM (`el.style.*`, `setProperty`, constructable stylesheets) niet.
   Waarden worden vóór beide paden gesanitized
   (`src/lib/dynamic-style.ts`), zodat user-data nooit uit zijn
   declaratie in het SSR-style-element kan breken. Statische sites zijn
   Tailwind-classes; interne style-props (profielkaarten) landen op een
   DynStyle-leaf en bereiken de DOM nooit als attribuut.
   Library-residu is aan de bron gesloten, niet met hashes: de Radix-
   primitieven die style-attributen in SSR-HTML zetten (accordion,
   aspect-ratio, checkbox, collapsible, radio-group, scroll-area,
   slider, switch, tabs, toggle-group) zijn vervangen door eigen
   implementaties met dezelfde API/classes/data-state en a11y-
   semantiek (`src/components/ui/primitives.test.tsx`,
   `ssr-style-attr.test.tsx` rendert elke primitief via SSR en eist
   nul style-attributen); vaul (injecteert een nonce-loos
   `<style>`-element) is vervangen door een eigen drawer; ongebruikte
   scaffold (input-otp, navigation-menu, resizable) is verwijderd en
   de bijbehorende dependencies zijn uit package.json. Radix- en
   Sonner-toasters mounten client-only (hun viewport/container draagt
   een hardcoded style-attribuut in SSR; leeg tot de eerste toast),
   Shiki-tokenstyles worden herschreven naar classes + CSSOM
   (`src/lib/shiki-style.ts`), chart-variabelen gaan client-side via
   een constructable stylesheet, en mail-/handtekeningpreviews
   (srcDoc erft de CSP van de embedder) herschrijven hun preview-kopie
   naar CSSOM (`src/lib/preview-html.ts`, `HtmlPreviewFrame`) — de
   HTML die gebruikers kopiëren of versturen blijft ongewijzigd.
   E-mailtemplates houden inline styles (mail-HTML, geen
   browserdocument). De nulstand is afgedwongen door
   `src/test/style-src-ratchet.test.ts` (AST-scan: geen style-prop op
   een DOM-element, geen `<style>` zonder nonce).
5. **frame-src/connect-src/img-src/media-src houden `https:`** op
   publieke pagina's: user-embeds (agenda/kaart/media) en user-media
   zijn per ontwerp willekeurige https-origins. Auth/secure zijn wél
   dicht (`connect-src 'self'`, secure `frame-src 'none'`).
6. **Geen Trusted Types default/identity policy.** Een onbekende
   derde-partij innerHTML/script-sink faalt dicht (geblokkeerd +
   rapport op het eigen endpoint) in plaats van gesaneerd door te
   laten. Dat is bewust: elke nieuwe sink vraagt een bronfix; een
   nieuwe policy is geen optie zolang de sink aan de bron weg kan.
7. **Statische assets** (`/assets/*`, fonts/img) omzeilen de app-handler
   op Vercel; de Nitro Build Output config
   (`scripts/nitro-target.ts`) zet daar nosniff/CORP/HSTS/referrer. In
   self-host doet Caddy hetzelfde voor de http-redirect en de interne
   403; de app-headers dekken de geproxiede antwoorden.
