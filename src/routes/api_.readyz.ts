import { createFileRoute } from "@tanstack/react-router";

/**
 * Readiness probe (zero-Vercel P1b): this node may receive traffic.
 * 200 only when the database answers, the code schema level is reported
 * and the process is not draining after SIGTERM. No caching and no
 * per-minute memo (unlike the public status probe): a load balancer must
 * see a draining or database-less node immediately. Caddy refuses this
 * path publicly on self-host, but on Vercel there is no Caddy: the
 * readyzGuard shield (mandatory READYZ_TOKEN bearer, or strict
 * private/loopback on a self-hosted node only) runs before anything
 * internal is answered, so this is never a public oracle.
 */
export const Route = createFileRoute("/api_/readyz")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { readyzGuard } = await import("@/lib/readyz-guard");
        const denied = await readyzGuard(request);
        if (denied) return denied;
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
          const { sql } = await import("@/shared/platform/neon");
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
