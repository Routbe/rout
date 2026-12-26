/**
 * Browser binding for magic links (`ml_binding` cookie).
 *
 * The POST-confirmation page (magic-link-confirm.ts) stops a scanner
 * that merely fetches or renders the mailed URL. It does not stop a
 * scanner that detonates the page in a real browser and submits the
 * form, nor anyone who obtains the link and clicks through themselves:
 * both look exactly like the member.
 *
 * Binding closes that: the browser that *requests* the link receives a
 * random nonce in an HttpOnly cookie, and the mailed URL carries an
 * HMAC tag over (token, nonce). Redemption requires the cookie whose
 * nonce matches the tag. A scanner or a forwarded link has the URL but
 * not the member's cookie, so its POST is refused and — crucially —
 * the token is not consumed; the member's own click still works.
 *
 * Cross-device sign-in (request on desktop, read mail on phone) cannot
 * present the cookie. That path already exists and is stronger: typing
 * the 8-character code from the same mail. A successful code redeem
 * mints a short-lived, token-bound proof assertion that the gateway
 * accepts in place of the binding. The assertion is only issued after
 * the code's single-use database redeem succeeded, so it cannot be
 * obtained from the link alone.
 *
 * Stateless by design: no table, no new secret. Tags and proofs are
 * HMAC-SHA256 under the existing auth secret with domain-separated
 * labels, verified in constant time. The nonce never leaves the
 * browser; only its hash enters the tag computation.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const ML_BINDING_COOKIE = "ml_binding";
/** Matches the magic-link lifetime (15 minutes) and the code TTL. */
export const ML_BINDING_MAX_AGE_SEC = 15 * 60;
/**
 * Nonces kept per browser, newest first. Rotating to a single fresh
 * nonce orphaned every earlier mailed link the moment a second link
 * was requested — including requests that sent no mail at all (bot
 * check, rate limit, mailbox cap, no such account), because the
 * cookie is minted before those gates run. Keeping the last few
 * nonces means an earlier link stays redeemable in the browser that
 * asked for it; a scanner still has none of them. The mailbox cap
 * (3 mails / 10 min) bounds how many live links one address can
 * have, so 8 slots cover refusal bursts between real requests.
 */
export const ML_BINDING_MAX_NONCES = 8;
/** Code-proof assertions live just long enough for one form POST. */
export const ML_CODE_PROOF_TTL_SEC = 120;

const NONCE_RE = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url
const TAG_RE = /^[A-Za-z0-9_-]{43}$/; // HMAC-SHA256, base64url
const PROOF_RE = /^(\d{10})\.([A-Za-z0-9_-]{43})$/;

// Callers pass the resolved auth secret in (resolveAuthSecret in
// better-auth.server.ts owns the env alias rules); this module never
// reads env itself, so there is exactly one place that decides what
// the secret is.

function hmacTag(secret: string, label: string, parts: string[]): string {
  return createHmac("sha256", secret)
    .update([label, ...parts].join(":"))
    .digest("base64url");
}

function tagEquals(expected: string, presented: string): boolean {
  const a = Buffer.from(expected);
  const b = Buffer.from(presented);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Fresh binding nonce for one magic-link request. */
export function newMlBindingNonce(): string {
  return randomBytes(32).toString("base64url");
}

/**
 * `Set-Cookie` value for the binding nonce. HttpOnly (page script never
 * reads it), Secure (HTTPS only), SameSite=Lax (the mailed link is a
 * cross-site top-level navigation and must still carry it; Lax withholds
 * it from cross-site POSTs, which is exactly the login-CSRF shape),
 * scoped to the auth API so it rides on nothing else.
 */
export function mlBindingCookie(nonces: string | string[]): string {
  const value = (Array.isArray(nonces) ? nonces : [nonces]).join(".");
  return `${ML_BINDING_COOKIE}=${value}; Path=/api/auth; Max-Age=${ML_BINDING_MAX_AGE_SEC}; HttpOnly; Secure; SameSite=Lax`;
}

/**
 * The binding nonces a request carries, newest first (empty when
 * absent/malformed). A pre-multi-nonce cookie is a single nonce and
 * parses as a one-element list, so in-flight links survive the
 * upgrade. Malformed entries are dropped, never trusted.
 */
export function mlBindingNoncesFromRequest(request: Request): string[] {
  const header = request.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === ML_BINDING_COOKIE) {
      const seen = new Set<string>();
      for (const value of rest.join("=").split(".")) {
        if (NONCE_RE.test(value)) seen.add(value);
        if (seen.size >= ML_BINDING_MAX_NONCES) break;
      }
      return [...seen];
    }
  }
  return [];
}

/** The newest binding nonce a request carries, or null. Issuance tags with this one. */
export function mlBindingNonceFromRequest(request: Request): string | null {
  return mlBindingNoncesFromRequest(request)[0] ?? null;
}

/**
 * Returns a copy of the request with the binding cookie injected, so
 * downstream handlers (which read the cookie to tag the mailed link)
 * see the nonce even on the very first request, before the browser
 * could have stored it, plus the Set-Cookie value the gateway must
 * send back. The fresh nonce goes first (issuance tags with it) and
 * the previous nonces stay behind it, capped at
 * ML_BINDING_MAX_NONCES: rotating must not orphan a link that is
 * already in the member's inbox, least of all when this request
 * turns out to send no mail (see ML_BINDING_MAX_NONCES).
 */
export async function rotateMlBinding(
  request: Request,
  nonce: string,
): Promise<{ request: Request; setCookie: string }> {
  const nonces = [nonce, ...mlBindingNoncesFromRequest(request).filter((n) => n !== nonce)].slice(
    0,
    ML_BINDING_MAX_NONCES,
  );
  const headers = new Headers(request.headers);
  const kept = (headers.get("cookie") ?? "")
    .split(";")
    .map((c) => c.trim())
    .filter((c) => c && !c.startsWith(`${ML_BINDING_COOKIE}=`));
  kept.push(`${ML_BINDING_COOKIE}=${nonces.join(".")}`);
  headers.set("cookie", kept.join("; "));
  // Rebuild from parts, never `new Request(request, …)`: the Nitro/h3
  // request object is not an undici Request and that constructor
  // throws inside undici (boot-e2e proof). The sign-in body is a
  // small JSON document, so buffering it as text is safe; content
  // length is recomputed by the constructor.
  const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
  headers.delete("content-length");
  return {
    request: new Request(request.url, { method: request.method, headers, body }),
    setCookie: mlBindingCookie(nonces),
  };
}

/**
 * Tag appended to the mailed URL as `&bind=…`. Binds this token to this
 * browser's nonce without revealing the nonce.
 */
export function mlBindingTag(secret: string, token: string, nonce: string): string {
  const nonceHash = createHash("sha256").update(nonce).digest("hex");
  return hmacTag(secret, "rout:ml-binding:v1", [token, nonceHash]);
}

/** True when `bind` is the tag for this token under this nonce. */
export function verifyMlBinding(
  secret: string,
  token: string,
  nonce: string | string[] | null,
  bind: string | null,
): boolean {
  if (!bind || !TAG_RE.test(bind)) return false;
  const nonces = (Array.isArray(nonce) ? nonce : nonce ? [nonce] : []).filter((n) =>
    NONCE_RE.test(n),
  );
  // Every candidate is checked; which slot matched is not observable.
  let ok = false;
  for (const candidate of nonces.slice(0, ML_BINDING_MAX_NONCES)) {
    ok = tagEquals(mlBindingTag(secret, token, candidate), bind) || ok;
  }
  return ok;
}

/**
 * Appends the binding tag to an issued magic-link URL. Returns the URL
 * unchanged when there is no nonce to bind to (request did not come
 * through the gateway): such a link cannot redeem by click — the code
 * in the same mail remains the path — rather than silently issuing an
 * unbound, scanner-redeemable link.
 */
export function bindMagicLinkUrl(secret: string, url: string, nonce: string | null): string {
  if (!nonce) return url;
  try {
    const parsed = new URL(url);
    const token = parsed.searchParams.get("token");
    if (!token) return url;
    parsed.searchParams.set("bind", mlBindingTag(secret, token, nonce));
    return parsed.toString();
  } catch {
    return url;
  }
}

/**
 * Proof that the member typed the code for this token, minted by the
 * code-redeem endpoint and presented by the client on the redemption
 * POST in place of the browser binding.
 */
export function mintMlCodeProof(secret: string, token: string, nowSec: number): string {
  const exp = nowSec + ML_CODE_PROOF_TTL_SEC;
  return `${exp}.${hmacTag(secret, "rout:ml-code-proof:v1", [token, String(exp)])}`;
}

export function verifyMlCodeProof(
  secret: string,
  token: string,
  proof: string | null,
  nowSec: number,
): boolean {
  if (!proof) return false;
  const match = PROOF_RE.exec(proof);
  if (!match) return false;
  const exp = Number(match[1]);
  if (exp < nowSec || exp > nowSec + ML_CODE_PROOF_TTL_SEC + 60) return false;
  const expected = hmacTag(secret, "rout:ml-code-proof:v1", [token, match[1]!]);
  return tagEquals(expected, match[2]!);
}
