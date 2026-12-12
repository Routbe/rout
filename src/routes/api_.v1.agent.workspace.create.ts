import { createFileRoute } from "@tanstack/react-router";

/**
 * POST /api/v1/agent/workspace/create — one-shot agent workspace provisioning
 * in the anonymous quarantine lane: no proof-of-work required (an optional
 * scope=sandbox proof enters the higher-quota PoW lane). Send Idempotency-Key
 * per logical operation for safe replay. This route only adapts HTTP.
 */
export const Route = createFileRoute("/api_/v1/agent/workspace/create")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const { createAgentWorkspace } = await import("@/lib/agent/agent-v1.server");
        return createAgentWorkspace(request);
      },
    },
  },
});
