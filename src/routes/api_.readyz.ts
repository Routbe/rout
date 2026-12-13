import { createFileRoute } from "@tanstack/react-router";

/**
 * Readiness probe (zero-Vercel P1b): this node may receive traffic.
 * 200 only when the database answers, the code schema level is reported
 * and the process is not draining after SIGTERM. No caching and no
 * per-minute memo (unlike the public status probe): a load balancer must
 * see a draining or database-less node immediately. Caddy refuses this
 * path publicly; it exists for the container healthcheck and the LB.
 */
export const Route = createFileRoute("/api_/readyz")({
  server: {
    handlers: {
      GET: async () => {
        const { isDraining } = await import("@/lib/draining");
        const { CODE_SCHEMA_LEVEL } = await import("@/lib/schema-version");
        if (isDraining()) {
          return Response.json(
            { status: "draining", schema: CODE_SCHEMA_LEVEL },
            { status: 503, headers: { "cache-control": "no-store" } },
          );
        }
        let ready = true;
        try {
          const { sql } = await import("@/lib/neon");
          await sql`SELECT 1`;
        } catch {
          ready = false;
        }
        return Response.json(
          { status: ready ? "ready" : "not_ready", schema: CODE_SCHEMA_LEVEL },
          { status: ready ? 200 : 503, headers: { "cache-control": "no-store" } },
        );
      },
    },
  },
});
