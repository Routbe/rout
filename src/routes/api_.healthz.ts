import { createFileRoute } from "@tanstack/react-router";

/**
 * Liveness probe (zero-Vercel P1b): the process is up and answering.
 * Deliberately no database, no cache, no caller data — a liveness check
 * that fails on a database outage would restart-loop every node at once.
 * Readiness (database + schema + not draining) is /api/readyz.
 */
export const Route = createFileRoute("/api_/healthz")({
  server: {
    handlers: {
      GET: async () =>
        Response.json(
          { status: "alive" },
          { headers: { "cache-control": "no-store" } },
        ),
    },
  },
});
