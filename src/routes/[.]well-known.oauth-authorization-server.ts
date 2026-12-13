import { createFileRoute } from "@tanstack/react-router";

/** RFC 8414 authorization-server metadata (same document as OIDC discovery). */
export const Route = createFileRoute("/.well-known/oauth-authorization-server")({
  server: {
    handlers: {
      GET: async () => {
        const { authorizationServerMetadata } = await import("@/lib/oauth/as-metadata.server");
        return authorizationServerMetadata();
      },
    },
  },
});
