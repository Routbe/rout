import { createFileRoute } from "@tanstack/react-router";

/**
 * Double opt-in confirmation for e-mail forwarding (audit H2).
 * GET renders a confirmation page only (mail-scanner prefetch safe);
 * POST consumes the single-use token. See forwarding-confirm-route.server.ts.
 */
export const Route = createFileRoute("/api_/public/email/confirm-forward")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { confirmForwardGet } = await import("@/lib/forwarding-confirm-route.server");
        return confirmForwardGet(request);
      },
      POST: async ({ request }) => {
        const { confirmForwardPost } = await import("@/lib/forwarding-confirm-route.server");
        return confirmForwardPost(request);
      },
    },
  },
});
