import { createFileRoute } from "@tanstack/react-router";

/**
 * GET /.well-known/oauth-protected-resource/api/mcp — RFC 9728
 * path-insertion variant for the MCP resource; the 401 challenge on
 * /api/mcp points here.
 */
export const Route = createFileRoute("/.well-known/oauth-protected-resource/api/mcp")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { publicOrigin } = await import("@/lib/agent/agent-auth.server");
        const { protectedResourceMetadata } = await import("@/lib/oauth/agent-lane");
        return Response.json(protectedResourceMetadata(publicOrigin(request), "/api/mcp"), {
          headers: { "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" },
        });
      },
    },
  },
});
