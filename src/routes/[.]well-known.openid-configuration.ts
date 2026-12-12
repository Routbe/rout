import { createFileRoute } from "@tanstack/react-router";

/** OIDC discovery voor "Login met ROUT" (zelfde document als RFC 8414). */
export const Route = createFileRoute("/.well-known/openid-configuration")({
  server: {
    handlers: {
      GET: async () => {
        const { authorizationServerMetadata } = await import("@/lib/oauth/as-metadata.server");
        return authorizationServerMetadata();
      },
    },
  },
});
