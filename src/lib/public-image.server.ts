import { pinnedOutboundFetch } from "./security/ssrf-guard.server";
import { cachedRemoteImage, limitedImageBody } from "./integrations/mastodon.server";

/** Optional persistent caching must not prevent the same protected server fetch. */
export async function readPublicImage(raw: string): Promise<Response> {
  // Hard overall deadline: no outbound step may hold the proxy open.
  return Promise.race([
    readPublicImageInner(raw),
    new Promise<Response>((resolve) => setTimeout(() => resolve(new Response("Image unavailable", { status: 502 })), 12000)),
  ]);
}

async function readPublicImageInner(raw: string): Promise<Response> {
  const t0 = Date.now();
  const step = (name: string, extra = "") => console.info(`[proxy-image] step=${name} ms=${Date.now() - t0}${extra}`);
  try {
    const cached = await cachedRemoteImage(raw);
    step("cache", ` status=${cached.status}`);
    if (cached.ok || cached.status !== 503) return cached;
    // Never await cancel(): in Bun, cancelling the cloned 503 body
    // never settles, which held admin (storage unconfigured) until
    // the 12s overall race while rout (cache configured) returned
    // before this line. Fire-and-forget; body is a tiny local string.
    void cached.body?.cancel().catch(() => {});
  } catch (error) {
    step("cache_error", ` error=${error instanceof Error ? error.name : "unknown"}`);
    const status = error instanceof Error && "status" in error ? error.status : null;
    if (status === 400 || status === 413 || status === 415) throw error;
  }
  step("direct_start");
  const upstream = await pinnedOutboundFetch(raw, { headers: { accept: "image/jpeg,image/png,image/webp", "user-agent": "ROUT image proxy" } }, { timeoutMs: 8000, maxBytes: 5 * 1024 * 1024 });
  step("direct_response", ` status=${upstream.status}`);
  if (!upstream.ok) return new Response("Image unavailable", { status: 502 });
  const bytes = await limitedImageBody(upstream);
  step("direct_body");
  return new Response(bytes as BodyInit, { headers: {
    "content-type": (upstream.headers.get("content-type") ?? "").split(";")[0],
    "cache-control": "public, max-age=86400, s-maxage=86400",
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "content-security-policy": "default-src 'none'",
  } });
}