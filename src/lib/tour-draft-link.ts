/**
 * Binding of a tour draft to one specific sign-in link.
 *
 * When a sign-in link is requested from a browser that holds a tour draft, the
 * draft is copied under a key derived from the recipient's e-mail and a fresh
 * 256-bit nonce. The nonce travels only inside that link (callback URL), so the
 * copy can be found only by whoever opens exactly that link and ends up signed
 * in as exactly that e-mail address. It is taken (deleted) on first use.
 * A copy can never be found by e-mail alone, so nobody can plant a draft for
 * someone else's address by requesting a link for it.
 */
export const TOUR_LINK_PARAM = "tl";
export const TOUR_LINK_NONCE_RE = /^[0-9a-f]{64}$/;

export function newTourLinkNonce(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Storage key (fits the `token:` key rule of rout_onboarding_key_ok, db/0238). */
export async function tourLinkKey(email: string, nonce: string): Promise<string> {
  const input = new TextEncoder().encode(`rout-tour-link-v1\n${email.trim().toLowerCase()}\n${nonce}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return `link-${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** Adds the nonce to the link's callback URL; the rest of the link is untouched. */
export function withTourLinkNonce(link: string, nonce: string): string {
  const url = new URL(link);
  const raw = url.searchParams.get("callbackURL") ?? "/auth/continue";
  const relative = raw.startsWith("/") && !raw.startsWith("//");
  const cb = new URL(raw, url.origin);
  cb.searchParams.set(TOUR_LINK_PARAM, nonce);
  url.searchParams.set("callbackURL", relative ? `${cb.pathname}${cb.search}` : cb.toString());
  return url.toString();
}
