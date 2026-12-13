import { createFileRoute } from "@tanstack/react-router";
import { APP_SESSION_COOKIE, LEGACY_APP_SESSION_COOKIE } from "@/lib/app-session.server";

/**
 * Wist het eigen ROUT-sessiekoekje (gebruikt door aanmeldwijzen buiten Neon
 * Auth, zoals Bluesky). Neon Auth wist zijn eigen cookie apart.
 */
function clear(): Response {
  const headers = new Headers({ "Cache-Control": "no-store" });
  for (const name of [APP_SESSION_COOKIE, LEGACY_APP_SESSION_COOKIE]) {
    headers.append("Set-Cookie", `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  }
  return new Response(null, { status: 204, headers });
}

export const Route = createFileRoute("/api_/public/session/logout")({
  server: {
    handlers: {
      POST: async () => clear(),
      GET: async () => clear(),
    },
  },
});
