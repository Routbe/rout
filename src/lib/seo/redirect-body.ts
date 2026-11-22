/**
 * Redirects with a minimal HTML body (SEO S1).
 *
 * Bing flags a 301/308 with an empty body as an empty page. Every HTML-page
 * redirect therefore carries a tiny static document with a title, a canonical
 * pointing at the target and a plain link, so a crawler that does not follow
 * the Location header still sees where the page lives. Status, Location and
 * every other header stay exactly as the router set them.
 */

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

const escapeHtml = (value: string) =>
  value.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);

/** Only page navigations: no server functions, APIs or non-GET requests. */
export function wantsRedirectBody(request: Request): boolean {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  const path = new URL(request.url).pathname;
  return !path.startsWith("/_serverFn") && !path.startsWith("/api/") && !path.startsWith("/.well-known/");
}

/** The static document for a redirect to `target` (absolute URL). */
export function redirectDocument(target: string, lang = "en"): string {
  const url = new URL(target);
  const label = `${url.host}${url.pathname === "/" ? "" : url.pathname}`;
  const href = escapeHtml(url.toString());
  const safeLabel = escapeHtml(label);
  return `<!doctype html><html lang="${escapeHtml(lang)}"><head><meta charset="utf-8"><title>${safeLabel} | ROUT</title><meta name="robots" content="noindex"><link rel="canonical" href="${href}"><meta http-equiv="refresh" content="0; url=${href}"></head><body><h1>${safeLabel}</h1><p><a href="${href}">${href}</a></p></body></html>`;
}

/** Adds the static body to an empty HTML-page redirect; any other response is returned untouched. */
export async function withRedirectBody(request: Request, response: Response): Promise<Response> {
  if (!REDIRECTS.has(response.status) || !wantsRedirectBody(request)) return response;
  const location = response.headers.get("location");
  if (!location) return response;
  const existing = response.body ? await response.clone().text() : "";
  if (existing.trim()) return response;
  let target: string;
  try {
    target = new URL(location, request.url).toString();
  } catch {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set("content-type", "text/html; charset=utf-8");
  headers.delete("content-length");
  const lang = headers.get("content-language") ?? "en";
  const body = request.method === "HEAD" ? null : redirectDocument(target, lang);
  return new Response(body, { status: response.status, statusText: response.statusText, headers });
}
