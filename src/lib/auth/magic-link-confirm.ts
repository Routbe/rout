/**
 * Scanner-proof magic-link redemption.
 *
 * Better Auth's magic-link plugin redeems on `GET /magic-link/verify` and
 * consumes the token atomically on that first call. Mail scanners and link
 * prefetchers (Safe Links, Proofpoint, …) issue exactly that GET before the
 * member ever clicks, so the real click lands on a burned token
 * (`INVALID_TOKEN` → "link expired") and a session is minted in the scanner.
 *
 * The gateway therefore never forwards a GET verify to Better Auth. A GET
 * only renders this confirmation page — no database read, no token lookup,
 * nothing consumed, however often a scanner fetches it. Redemption happens
 * exclusively on the POST of its form, which the gateway rewrites to the
 * GET Better Auth expects. The page carries no JavaScript and no external
 * resource, so a scanner that renders it still cannot redeem: only a human
 * pressing the button posts.
 *
 * The e-mailed URL gains a browser-binding tag (`&bind=…`, see
 * magic-link-binding.server.ts): redemption additionally requires the
 * `ml_binding` cookie of the browser that requested the link, or the
 * code-proof assertion minted when the member typed the code instead.
 * A form-submitting scanner or a forwarded link has neither, so its
 * POST is refused and the token stays unconsumed for the member.
 * The typed-code path posts directly (see `submitMagicLinkConfirm`)
 * because typing the code already is the human action.
 */

export const MAGIC_LINK_VERIFY_PATH = "/magic-link/verify";

/** Query fields Better Auth's verify endpoint understands; all else is dropped. */
const FORWARDED_FIELDS = ["token", "callbackURL", "errorCallbackURL", "newUserCallbackURL"] as const;

/**
 * Gateway-only fields that ride the confirmation form but must never
 * reach Better Auth: `bind` (browser-binding tag from the mailed URL)
 * and `proof` (code-proof assertion from the typed-code path). The
 * gateway verifies one of them before rewriting the POST; the rewrite
 * strips both.
 */
export const MAGIC_LINK_BIND_FIELD = "bind";
export const MAGIC_LINK_PROOF_FIELD = "proof";
const GATEWAY_FIELDS = [MAGIC_LINK_BIND_FIELD, MAGIC_LINK_PROOF_FIELD] as const;
const GATEWAY_FIELD_RE = /^[A-Za-z0-9._~-]{1,128}$/;

/** Better Auth tokens are short random strings; anything else is not ours to forward. */
const TOKEN_RE = /^[A-Za-z0-9._~-]{8,512}$/;
const MAX_CALLBACK_LENGTH = 2048;

type Locale = "nl" | "en" | "fr" | "de";

const COPY: Record<Locale, { title: string; body: string; button: string }> = {
  nl: {
    title: "Inloggen bij ROUT",
    body: "Bevestig dat je wilt inloggen. Deze link werkt één keer en vervalt na 15 minuten.",
    button: "Inloggen",
  },
  en: {
    title: "Sign in to ROUT",
    body: "Confirm that you want to sign in. This link works once and expires after 15 minutes.",
    button: "Sign in",
  },
  fr: {
    title: "Se connecter à ROUT",
    body: "Confirmez que vous voulez vous connecter. Ce lien ne fonctionne qu'une fois et expire après 15 minutes.",
    button: "Se connecter",
  },
  de: {
    title: "Bei ROUT anmelden",
    body: "Bestätige, dass du dich anmelden möchtest. Dieser Link funktioniert einmal und läuft nach 15 Minuten ab.",
    button: "Anmelden",
  },
};

function localeFromAcceptLanguage(header: string | null): Locale {
  const first = (header ?? "").split(",")[0]?.trim().slice(0, 2).toLowerCase();
  return first === "en" || first === "fr" || first === "de" ? first : "nl";
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/**
 * The fields worth forwarding, or null when there is no plausible token.
 * A missing/malformed token still gets the same page shape from the caller
 * with no form, so the response never reveals whether a token exists.
 */
export function magicLinkFields(params: URLSearchParams): URLSearchParams | null {
  const token = params.get("token") ?? "";
  if (!TOKEN_RE.test(token)) return null;
  const fields = new URLSearchParams();
  for (const name of FORWARDED_FIELDS) {
    const value = params.get(name);
    if (!value) continue;
    if (name !== "token" && value.length > MAX_CALLBACK_LENGTH) return null;
    fields.set(name, value);
  }
  for (const name of GATEWAY_FIELDS) {
    const value = params.get(name);
    if (value && GATEWAY_FIELD_RE.test(value)) fields.set(name, value);
  }
  return fields;
}

export function renderMagicLinkConfirmPage(request: Request): string {
  const url = new URL(request.url);
  const locale = localeFromAcceptLanguage(request.headers.get("accept-language"));
  const copy = COPY[locale];
  const fields = magicLinkFields(url.searchParams);
  const hidden = fields
    ? [...fields.entries()]
        .map(([name, value]) => `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`)
        .join("")
    : "";
  const form = fields
    ? `<form method="post" action="/api/auth${MAGIC_LINK_VERIFY_PATH}">${hidden}<button type="submit">${escapeHtml(copy.button)}</button></form>`
    : "";
  return [
    "<!doctype html>",
    `<html lang="${locale}"><head><meta charset="utf-8">`,
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    `<title>${escapeHtml(copy.title)}</title>`,
    "<style>body{font-family:system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#faf9f6;color:#111}main{max-width:22rem;padding:2rem;text-align:center}button{font:inherit;font-weight:600;padding:.8rem 2rem;border:0;border-radius:.6rem;background:#111;color:#fff;cursor:pointer}</style>",
    "</head><body><main>",
    `<h1>${escapeHtml(copy.title)}</h1><p>${escapeHtml(copy.body)}</p>${form}`,
    "</main></body></html>",
  ].join("");
}

/**
 * GET answer for `/magic-link/verify`: always the confirmation page, always
 * 200, never a session cookie, never a token lookup. Identical for valid,
 * expired, burned and invented tokens — no oracle, nothing to burn.
 */
const CONFIRM_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  // No script, no subresource, no framing: a rendering scanner gets a
  // dead page, and the token in the form cannot leak to a third party.
  "content-security-policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
} as const;

export function magicLinkConfirmResponse(request: Request): Response {
  const page = renderMagicLinkConfirmPage(request);
  // HEAD is the other verb scanners and prefetchers use. It must be
  // exactly as inert as GET — same headers, no body, no token lookup,
  // nothing consumed — and never fall through to Better Auth, whose
  // GET handler would burn the token. The gateway routes HEAD here
  // explicitly; this branch is what makes that safe.
  if (request.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: { ...CONFIRM_HEADERS, "content-length": String(new TextEncoder().encode(page).length) },
    });
  }
  return new Response(page, { status: 200, headers: { ...CONFIRM_HEADERS } });
}

const REFUSAL_COPY: Record<
  Locale,
  { title: string; binding: string; confirm: string; again: string }
> = {
  nl: {
    title: "Inloggen bij ROUT",
    binding:
      "Deze link is aangevraagd in een andere browser. Open hem in dezelfde browser als waarin je hem aanvroeg, of vraag hier een nieuwe link aan en gebruik de code uit die e-mail. Je link is niet verbruikt.",
    confirm:
      "Bevestig het inloggen via de link in je e-mail. Je link is niet verbruikt.",
    again: "Opnieuw inloggen",
  },
  en: {
    title: "Sign in to ROUT",
    binding:
      "This link was requested in a different browser. Open it in the same browser you requested it in, or request a new link here and use the code from that e-mail. Your link has not been used up.",
    confirm: "Confirm signing in via the link in your e-mail. Your link has not been used up.",
    again: "Sign in again",
  },
  fr: {
    title: "Se connecter à ROUT",
    binding:
      "Ce lien a été demandé dans un autre navigateur. Ouvrez-le dans le navigateur où vous l'avez demandé, ou demandez un nouveau lien ici et utilisez le code de cet e-mail. Votre lien n'a pas été consommé.",
    confirm:
      "Confirmez la connexion via le lien dans votre e-mail. Votre lien n'a pas été consommé.",
    again: "Se reconnecter",
  },
  de: {
    title: "Bei ROUT anmelden",
    binding:
      "Dieser Link wurde in einem anderen Browser angefordert. Öffne ihn in demselben Browser, in dem du ihn angefordert hast, oder fordere hier einen neuen Link an und verwende den Code aus dieser E-Mail. Dein Link wurde nicht verbraucht.",
    confirm:
      "Bestätige die Anmeldung über den Link in deiner E-Mail. Dein Link wurde nicht verbraucht.",
    again: "Erneut anmelden",
  },
};

/**
 * Refusal for a redemption POST that must not reach Better Auth.
 *
 * The common case is a member opening the mailed link on their phone
 * after requesting it on a desktop: the confirmation form posts, the
 * binding cookie is absent, and the answer lands in a browser as a
 * full-page navigation. That member must get a readable page with a
 * way forward — never raw JSON. API-shaped callers (no `text/html`
 * in Accept) keep the machine-readable code. Either way the token is
 * not consumed and nothing about it is reflected back.
 */
export function magicLinkRefusalResponse(
  request: Request,
  code: "magic_link_binding_required" | "magic_link_confirm_required",
  message: string,
): Response {
  if (!(request.headers.get("accept") ?? "").includes("text/html")) {
    return Response.json(
      { code, message },
      { status: 403, headers: { "cache-control": "no-store" } },
    );
  }
  const locale = localeFromAcceptLanguage(request.headers.get("accept-language"));
  const copy = REFUSAL_COPY[locale];
  const body = code === "magic_link_binding_required" ? copy.binding : copy.confirm;
  const page = [
    "<!doctype html>",
    `<html lang="${locale}"><head><meta charset="utf-8">`,
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    `<title>${escapeHtml(copy.title)}</title>`,
    "<style>body{font-family:system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#faf9f6;color:#111}main{max-width:22rem;padding:2rem;text-align:center}a{display:inline-block;font-weight:600;padding:.8rem 2rem;border-radius:.6rem;background:#111;color:#fff;text-decoration:none}</style>",
    "</head><body><main>",
    `<h1>${escapeHtml(copy.title)}</h1><p>${escapeHtml(body)}</p>`,
    `<p><a href="/auth/sign-in">${escapeHtml(copy.again)}</a></p>`,
    "</main></body></html>",
  ].join("");
  return new Response(page, { status: 403, headers: { ...CONFIRM_HEADERS } });
}

/**
 * A redemption POST must positively prove it came from our own page: a
 * same-host `Origin` (sent by every browser on a form POST) or
 * `Sec-Fetch-Site: same-origin`. Anything else — cross-site form, headerless
 * script, scanner replaying the token it read in the mail — is refused
 * before Better Auth sees it. This also closes login-CSRF, which the bare
 * GET link allowed through any `<img>` tag.
 */
export function isSameOriginPost(request: Request): boolean {
  // Sec-Fetch-Site is browser-generated and cannot be spoofed by a page, so
  // it decides first when present. This ordering matters: a form navigation
  // from a no-referrer document can carry an opaque `Origin: null`, which
  // must not veto a browser-attested same-origin POST (boot e2e proof).
  const site = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (site) return site === "same-origin";
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch {
    return false;
  }
}

/**
 * Turns the confirmation POST into the GET Better Auth's plugin registers,
 * or null when the POST must be refused (cross-origin, malformed token,
 * oversized callback). Cookies and user-agent ride along unchanged, so the
 * session binding and the two-factor hook see exactly the request they saw
 * for a direct link click.
 */
export interface MagicLinkRedeem {
  /** The GET Better Auth's plugin registers, gateway fields stripped. */
  request: Request;
  token: string;
  /** Browser-binding tag from the mailed URL, when present. */
  bind: string | null;
  /** Code-proof assertion from the typed-code path, when present. */
  proof: string | null;
}

export async function magicLinkRedeemRequest(request: Request): Promise<MagicLinkRedeem | null> {
  if (request.method !== "POST" || !isSameOriginPost(request)) return null;
  let form: FormData;
  try {
    form = await request.clone().formData();
  } catch {
    return null;
  }
  const params = new URLSearchParams();
  for (const name of [...FORWARDED_FIELDS, ...GATEWAY_FIELDS]) {
    const value = form.get(name);
    if (typeof value === "string" && value) params.set(name, value);
  }
  const fields = magicLinkFields(params);
  if (!fields) return null;
  const bind = fields.get(MAGIC_LINK_BIND_FIELD);
  const proof = fields.get(MAGIC_LINK_PROOF_FIELD);
  fields.delete(MAGIC_LINK_BIND_FIELD);
  fields.delete(MAGIC_LINK_PROOF_FIELD);
  const url = new URL(request.url);
  url.search = fields.toString();
  const headers = new Headers(request.headers);
  headers.delete("content-type");
  headers.delete("content-length");
  return {
    request: new Request(url, { method: "GET", headers }),
    token: fields.get("token")!,
    bind,
    proof,
  };
}

/**
 * Typed-code path: the member already proved presence by entering the code,
 * so post the redeemed link straight to the verify endpoint instead of
 * navigating to it (which would add a second, pointless confirmation).
 *
 * Fail-closed, with no navigation fallback: without a well-formed
 * code-proof assertion this device may have no binding cookie either
 * (that is the whole cross-device case), so posting anyway would land
 * on the binding refusal and navigating would strand the member on a
 * confirmation page whose button does the same. Returning false lets
 * the caller say so while the token stays unconsumed.
 */
export function submitMagicLinkConfirm(
  link: string,
  proof: string | null | undefined,
  doc: Document = document,
): boolean {
  if (!proof || !GATEWAY_FIELD_RE.test(proof)) return false;
  let url: URL;
  try {
    url = new URL(link, doc.location.href);
  } catch {
    return false;
  }
  const fields = url.pathname.endsWith(MAGIC_LINK_VERIFY_PATH) ? magicLinkFields(url.searchParams) : null;
  if (!fields) return false;
  // The code redeem minted this assertion for exactly this token; it
  // stands in for the browser binding on the cross-device path.
  fields.set(MAGIC_LINK_PROOF_FIELD, proof);
  const form = doc.createElement("form");
  form.method = "post";
  form.action = url.pathname;
  for (const [name, value] of fields.entries()) {
    const input = doc.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.appendChild(input);
  }
  doc.body.appendChild(form);
  form.submit();
  return true;
}
