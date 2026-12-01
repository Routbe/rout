/**
 * Tracking hygiene for public addresses. Browser-safe and shared by the
 * response edge and generated canonical/social URLs.
 */

const TRACKING_EXACT = new Set([
  "fbclid", "gclid", "gbraid", "wbraid", "dclid", "msclkid", "yclid", "twclid", "ttclid",
  "li_fat_id", "igshid", "mc_cid", "mc_eid", "_hsenc", "_hsmi", "mkt_tok", "srsltid",
]);

/** `ref` is a real, in-memory invitation only on these public landing pages. */
const REFERRAL_PATHS = new Set(["/", "/about", "/signup"]);

const normalizedPath = (pathname: string): string => {
  const path = pathname.startsWith("/") ? pathname : `/${pathname}`;
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
};

/** True for campaign/click identifiers, including `ref` outside referral pages. */
export function isTrackingParam(name: string, pathname = "/-"): boolean {
  const n = name.toLowerCase();
  if (n === "ref") return !REFERRAL_PATHS.has(normalizedPath(pathname));
  return n.startsWith("utm_") || TRACKING_EXACT.has(n);
}

/** The query without tracking parameters, order of the rest kept; null when unchanged. */
export function strippedSearch(url: URL): string | null {
  if (!url.search) return null;
  const original = [...url.searchParams];
  const kept = original.filter(([key]) => !isTrackingParam(key, url.pathname));
  if (kept.length === original.length) return null;
  const query = new URLSearchParams(kept).toString();
  return query ? `?${query}` : "";
}

/**
 * Removes tracking parameters from a generated public URL or absolute path.
 * Functional parameters (event, start, tl, tokens and referral `ref`) survive.
 */
export function withoutTrackingParams(raw: string): string {
  const relative = raw.startsWith("/");
  try {
    const url = new URL(raw, "https://rout.be");
    const search = strippedSearch(url);
    if (search === null) return raw;
    url.search = search;
    return relative ? `${url.pathname}${url.search}${url.hash}` : url.href;
  } catch {
    return raw;
  }
}
