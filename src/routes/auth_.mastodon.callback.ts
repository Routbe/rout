import { createFileRoute } from "@tanstack/react-router";
import { clearLinkIntent, maybeLinkToCurrentUser } from "@/lib/link-intent";
import {
  clearMastodonBrowserBindingCookie,
  mastodonBrowserBindingFromRequest,
} from "@/lib/mastodon-browser-binding";

/**
 * Stap 2 van de Mastodon-login. De instance stuurt het lid hier terug met een
 * code; die wisselen we in, we controleren het account en zetten daarna de
 * eigen ROUT-sessiecookie.
 */
export const Route = createFileRoute("/auth_/mastodon/callback")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const url = new URL(request.url);
        const code = url.searchParams.get("code");
        const state = url.searchParams.get("state");
        const failure = url.searchParams.get("error_description") ?? url.searchParams.get("error");

        const fail = (message: string) => {
          console.warn("[auth] mastodon callback failed", { message });
          const code = /denied/i.test(message) ? "access_denied" : "provider_rejected";
          const headers = new Headers({ location: `/auth/sign-in?error=${code}`, "cache-control": "no-store" });
          headers.append("set-cookie", clearMastodonBrowserBindingCookie());
          return new Response(null, { status: 303, headers });
        };

        if (failure || !code || !state) {
          return fail(failure ?? "De aanmelding bij je Fediverse-server is afgebroken.");
        }

        try {
          const { completeMastodonCallback } = await import("@/lib/mastodon-auth.server");
          const browserBinding = mastodonBrowserBindingFromRequest(request);
          const result = await completeMastodonCallback({ code, state, browserBinding });
          const linked = await maybeLinkToCurrentUser(request, "mastodon", result.subject, result.handle);
          if (linked) {
            const h = new Headers({ location: linked, "cache-control": "no-store" });
            h.append("set-cookie", clearMastodonBrowserBindingCookie());
            h.append("set-cookie", clearLinkIntent());
            return new Response(null, { status: 303, headers: h });
          }
          const { federatedSignInResponse } = await import("@/lib/auth/fediverse-session.server");
          const response = await federatedSignInResponse(request, "mastodon", result.subject);
          response.headers.append("set-cookie", clearMastodonBrowserBindingCookie());
          return response;
        } catch (error) {
          const message =
            error instanceof Error ? error.message : "Aanmelden via Mastodon mislukte.";
          return fail(message);
        }
      },
    },
  },
});
