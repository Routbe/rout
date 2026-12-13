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
  alleen op `/console/docs` en `/docs`, waar Shiki (`shiki/bundle/web`,
  `src/components/mdx/CodeBlock.tsx`) WebAssembly op de main thread
  compileert. De crypto-worker heeft zijn eigen beleid op zijn
  script-response; `/secure/*` heeft geen wasm.
- **Trusted Types afgedwongen**: `require-trusted-types-for 'script'` met
  alleen strikt benoemde policies `rout-svg rout-style rout-code
  rout-preview` — bewust géén `default` policy en nergens `createScript`,
  want een catch-all holt Trusted Types uit tot schijnveiligheid. Eigen
  sinks (QR/frame-SVG, chart-CSS, Shiki-HTML, knop-preview) gebruiken de
  benoemde policies; BOOT-script en JSON-LD zijn script-tekst met nonce.
  De enige dynamische script-sink was Zod: de object-schema-JIT en de
  `allowsEval`-probe roepen `new Function(...)` aan. Die is bij de bron
  verwijderd door Zod globaal op `jitless` te zetten vóór elke parse
  (`src/lib/zod-jitless.ts`, eerste import in `src/router.tsx`), bewezen
  met echte headless Chromium op homepage, profiel, passkey-login, OAuth
  authorize en rout.dlp.li: 0 Trusted Types-/CSP-fouten.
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
4. **style-src heeft geen `'unsafe-inline'` meer; style-attributen zijn
   een geteld residu buiten auth/secure.** `style-src`/`style-src-elem`
   zijn `'self'` + per-request nonce overal (chart-`<style>` draagt de
   nonce; ColorPicker-CSS staat in `src/styles.css`). Auth/secure
   documenten (`/login`, `/auth`, `/secure/*`) hebben
   `style-src-attr` met alleen een hash-gepinde `pointer-events:none`
   (Radix toast viewport SSR): hun componenten gebruiken Tailwind-classes
   en stylesheet-masks (RoutLogo/BrandLoader/SecondFactorStep).
   Elders blijft `style-src-attr 'unsafe-inline'` omdat React
   style-attributen geen nonce kunnen dragen; dat residu is geteld en
   geratchet (`src/test/style-src-ratchet.test.ts`, baseline 285 sites
   op 2026-12-13, was 289) en mag alleen dalen. Volledige sluiting
   vraagt de resterende dynamische style-attributen (kleuren, posities,
   afmetingen uit user-data) om te zetten naar classes/CSS-variabelen
   via CSSOM; dat is bewust geen big-bang in deze PR.
5. **frame-src/connect-src/img-src/media-src houden `https:`** op
   publieke pagina's: user-embeds (agenda/kaart/media) en user-media
   zijn per ontwerp willekeurige https-origins. Auth/secure zijn wél
   dicht (`connect-src 'self'`, secure `frame-src 'none'`).
6. **Geen Trusted Types default policy.** Een onbekende derde-partij
   innerHTML/script-sink faalt dicht (geblokkeerd + rapport op het eigen
   endpoint) in plaats van gesaneerd door te laten. Dat is bewust: elke
   nieuwe sink vraagt een bronfix of een strikt benoemde, enge policy.
7. **Statische assets** (`/assets/*`, fonts/img) omzeilen de app-handler
   op Vercel; de Nitro Build Output config
   (`scripts/nitro-target.ts`) zet daar nosniff/CORP/HSTS/referrer. In
   self-host doet Caddy hetzelfde voor de http-redirect en de interne
   403; de app-headers dekken de geproxiede antwoorden.
