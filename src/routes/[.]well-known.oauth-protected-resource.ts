import { createFileRoute } from "@tanstack/react-router";

/**
 * GET /.well-known/oauth-protected-resource — RFC 9728 protected-resource
 * metadata for the MCP resource (the connector entry point). The
 * path-specific variant lives in
 * [.]well-known.oauth-protected-resource.api.mcp.ts.
 */
export const Route = createFileRoute("/.well-known/oauth-protected-resource")({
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
