import { createFileRoute } from "@tanstack/react-router";
import { linkIntentCookie } from "@/lib/link-intent";

/**
 * Stap 1 van de Mastodon/Fediverse-login: ROUT registreert zich (indien nodig)
 * op de server die het lid opgeeft en stuurt daarna door naar de inlogpagina
 * van die server. De clientsecret van die instance blijft server-side.
 *
 * Open-redirect-bescherming: een link die niet vanaf een ROUT-pagina komt,
 * stuurt nooit meteen door naar een onbekende server. De bezoeker ziet eerst
 * een ROUT-pagina met de servernaam en bevestigt via een same-origin POST.
 */

async function redirectToInstance(
  request: Request,
  input: { instance: string; next: string; link: boolean; altcha?: string | null },
  status: 302 | 303,
): Promise<Response> {
  const { canonicalAppUrl, isApprovedHost } = await import("@/lib/app-url");
  const host = request.headers.get("host") ?? "";
  const origin =
    process.env["NEXT_PUBLIC_APP_URL"]?.replace(/\/$/, "") ||
    (isApprovedHost(host) && !host.startsWith("localhost")
      ? `https://${host}`
      : canonicalAppUrl());

  try {
    const { buildMastodonAuthorizeUrl } = await import("@/lib/mastodon-auth.server");
    const { url: authorizeUrl, browserBinding } = await buildMastodonAuthorizeUrl({
      instance: input.instance,
      origin,
      next: input.next,
      // Only spent when this instance has no cached registration yet:
      // a first-time registration needs a burned proof-of-work.
      authorizeRegistration: async () => {
        const { verifyAltcha } = await import("@/lib/altcha.server");
        return (await verifyAltcha(input.altcha ?? null, { request, action: "form" })).ok;
      },
    });
    const { mastodonBrowserBindingCookie } = await import("@/lib/mastodon-browser-binding");
    const headers = new Headers({ location: authorizeUrl, "cache-control": "no-store" });
    headers.append("set-cookie", mastodonBrowserBindingCookie(browserBinding));
    headers.append("set-cookie", linkIntentCookie(input.link));
    return new Response(null, { status, headers });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Aanmelden via Mastodon mislukte.";
    return new Response(null, {
      status: 303,
      headers: { location: `/auth/sign-in?mastodon_error=${encodeURIComponent(message)}` },
    });
  }
}

function signInError(message: string): Response {
  return new Response(null, {
    status: 303,
    headers: { location: `/auth/sign-in?mastodon_error=${encodeURIComponent(message)}` },
  });
}

export const Route = createFileRoute("/api_/public/mastodon/start")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        // Strikte IP-rate limit: registratie doet een uitgaand netwerkverzoek.
        const { guardShared } = await import("@/shared/platform/rate-limit-db.server");
        const limited = await guardShared(request, "mastodon-start", { limit: 10, windowSec: 60 }, { failClosed: true });
        if (limited) return limited;

        const url = new URL(request.url);
        const rawInstance = url.searchParams.get("instance") ?? "";
        const next = url.searchParams.get("next") ?? "/dashboard";
        const link = url.searchParams.get("link") === "1";

        const { normalizeInstance } = await import("@/lib/mastodon-instance");
        const instance = normalizeInstance(rawInstance);
        if (!instance) {
          return signInError(
            "That does not look like a Fediverse domain — try mastodon.social or your own server.",
          );
        }

        const { mayRedirectDirectly, confirmInstancePage } = await import(
          "@/lib/mastodon-start-rules"
        );
        // Direct redirect only when no new registration is needed: a
        // first-time instance always goes through the confirmation page,
        // where the proof-of-work for the registration is solved.
        const { canonicalAppUrl, isApprovedHost } = await import("@/lib/app-url");
        const host = request.headers.get("host") ?? "";
        const origin =
          process.env["NEXT_PUBLIC_APP_URL"]?.replace(/\/$/, "") ||
          (isApprovedHost(host) && !host.startsWith("localhost")
            ? `https://${host}`
            : canonicalAppUrl());
        const { mastodonRegistrationCached } = await import("@/lib/mastodon-auth.server");
        const cached = await mastodonRegistrationCached(instance, origin).catch(() => false);
        if (!cached || !mayRedirectDirectly(instance, request.headers.get("sec-fetch-site"))) {
          const dutch = /^nl\b/i.test(request.headers.get("accept-language") ?? "");
          let pow: import("@/lib/mastodon-start-rules").ConfirmPowChallenge | null = null;
          if (!cached) {
            const { createAltchaChallenge, powBindingFor } = await import("@/lib/altcha.server");
            pow = await createAltchaChallenge({ binding: await powBindingFor(request, "form") }).catch(() => null);
            if (!pow) return signInError("Aanmelden via Mastodon is tijdelijk niet beschikbaar.");
          }
          const { ensureRequestNonce } = await import("@/lib/csp-nonce");
          return new Response(
            confirmInstancePage({ instance, next, link, dutch, pow, nonce: ensureRequestNonce(request) }),
            {
              status: 200,
              headers: {
                "content-type": "text/html; charset=utf-8",
                "cache-control": "no-store",
                "referrer-policy": "no-referrer",
                "x-robots-tag": "noindex",
              },
            },
          );
        }

        return redirectToInstance(request, { instance, next, link }, 302);
      },
      POST: async ({ request }) => {
        const { guardShared } = await import("@/shared/platform/rate-limit-db.server");
        const limited = await guardShared(request, "mastodon-start", { limit: 10, windowSec: 60 }, { failClosed: true });
        if (limited) return limited;

        const { isApprovedHost } = await import("@/lib/app-url");
        const { isTrustedConfirmOrigin } = await import("@/lib/mastodon-start-rules");
        if (
          !isTrustedConfirmOrigin(
            request.headers.get("origin"),
            request.headers.get("host"),
            isApprovedHost,
          )
        ) {
          return new Response("Forbidden", { status: 403 });
        }

        const form = await request.formData().catch(() => null);
        const value = (key: string) => {
          const v = form?.get(key);
          return typeof v === "string" ? v.slice(0, key === "altcha" ? 4096 : 512) : "";
        };
        const { normalizeInstance } = await import("@/lib/mastodon-instance");
        const instance = normalizeInstance(value("instance"));
        if (!instance) {
          return signInError(
            "That does not look like a Fediverse domain — try mastodon.social or your own server.",
          );
        }
        return redirectToInstance(
          request,
          {
            instance,
            next: value("next") || "/dashboard",
            link: value("link") === "1",
            altcha: value("altcha") || null,
          },
          303,
        );
      },
    },
  },
});
