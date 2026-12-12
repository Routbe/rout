import { createFileRoute } from "@tanstack/react-router";

/**
 * GET /.well-known/oauth-protected-resource/api/agent — RFC 9728
 * path-insertion variant for the agent-API resource.
 */
export const Route = createFileRoute("/.well-known/oauth-protected-resource/api/agent")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { publicOrigin } = await import("@/lib/agent/agent-auth.server");
        const { protectedResourceMetadata } = await import("@/lib/oauth/agent-lane");
        return Response.json(protectedResourceMetadata(publicOrigin(request), "/api/agent"), {
          headers: { "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" },
        });
      },
    },
  },
});
