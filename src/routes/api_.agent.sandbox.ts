import { createFileRoute } from "@tanstack/react-router";

/**
 * Account-less entry for AI agents — the optional proof-of-work lane.
 * The anonymous one-shot (POST /api/v1/agent/workspace/create, no PoW) is
 * the main entrance; this two-step door stays for agents with a runtime
 * and earns a higher unclaimed quota.
 * GET  /api/agent/sandbox → a signed proof-of-work challenge (scope sandbox,
 *      10 min) with ready-to-run solvers.
 * POST /api/agent/sandbox → { challenge, solution, agent_name } → a sandbox key
 *      (`rsk_…`, SANDBOX_TTL_HOURS), shown once. Find `solution` such that
 *      sha256(challenge + ":" + solution) starts with `difficulty_bits` zero bits.
 *      With a DPoP header (RFC 9449) the key is bound to the agent's key pair.
 */
export const Route = createFileRoute("/api_/agent/sandbox")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { agentError, agentOk } = await import("@/lib/agent/responses");
        const { guardShared } = await import("@/shared/platform/rate-limit-db.server");
        const limited = await guardShared(request, "agent-sandbox-challenge", { limit: 20, windowSec: 3600 });
        if (limited) return limited;
        try {
          const { issueChallenge } = await import("@/lib/agent/agent-sandbox.server");
          const { SANDBOX_DPOP_ALGS } = await import("@/lib/agent/agent-protocol");
          return agentOk({
            ...(await issueChallenge()),
            how: 'sha256(challenge + ":" + solution) must start with difficulty_bits zero bits; solution = 1–64 alphanumerics.',
            dpop_signing_alg_values_supported: [...SANDBOX_DPOP_ALGS],
          });
        } catch (error) {
          console.error("[agent:sandbox] challenge", (error as Error).message);
          return agentError(503, "server_error", "Agent sandboxes are not available right now.");
        }
      },
      POST: async ({ request }) => {
        const { agentError, agentOk } = await import("@/lib/agent/responses");
        const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
        const { verifiedEdgeIp } = await import("@/lib/agent/egress-bucket");
        const { egressBucketFor } = await import("@/lib/agent/agent-sandbox.server");
        const { SANDBOX_VELOCITY_PER_HOUR } = await import("@/lib/agent/agent-protocol");
        const ip = verifiedEdgeIp(request.headers);
        const egressBucket = await egressBucketFor(ip);
        const velocity = await hitRateLimit("agent-sandbox-register", `${egressBucket}:${ip}`, {
          limit: SANDBOX_VELOCITY_PER_HOUR[egressBucket],
          windowSec: 3600,
        });
        if (!velocity.ok) return (await import("@/shared/lib/rate-limit-rules")).tooManyRequests(velocity.retryAfter);
        const { sandboxRegisterInput } = await import("@/lib/agent/agent-sandbox");
        const rawBody: unknown = await request.json().catch(() => null);
        const parsed = sandboxRegisterInput.safeParse(rawBody);
        if (!parsed.success) return (await import("@/lib/agent/responses")).agentValidationError(parsed.error, rawBody);
        // Garbage collection without a scheduler: every registration first purges
        // expired, unclaimed agent workspaces and sandbox keys (24-hour TTL).
        try {
          const { purgeUnclaimedAgentWorkspaces } = await import("@/lib/agent/agent-workspaces.server");
          await purgeUnclaimedAgentWorkspaces();
        } catch (error) {
          console.error("[agent:sandbox] purge", (error as Error).message);
        }
        // Optional RFC 9449 binding: a DPoP header must be valid, never silently ignored.
        let jkt: string | undefined;
        if (request.headers.get("dpop")) {
          const { sandboxDpop, dpopFailure } = await import("@/lib/agent/sandbox-dpop.server");
          const proof = await sandboxDpop(request);
          if (!proof.ok) return dpopFailure(proof);
          jkt = proof.jkt;
        }
        try {
          const { registerSandbox } = await import("@/lib/agent/agent-sandbox.server");
          const s = await registerSandbox({ lane: "pow", challenge: parsed.data.challenge, solution: parsed.data.solution, agentName: parsed.data.agent_name, ip, jkt });
          return agentOk(
            {
              sandbox_key: s.sandboxKey,
              token_type: s.tokenType,
              ...(jkt ? { dpop_jkt: jkt } : {}),
              expires_at: s.expiresAt,
              lane: s.lane,
              egress_bucket: s.egressBucket,
              next: `POST /api/agent/sandbox/workspace with Authorization: ${s.tokenType} <sandbox_key>${jkt ? " and a fresh DPoP proof (ath = base64url(SHA-256(sandbox_key)))" : ""}`,
              note: jkt
                ? "Shown once. Bound to your DPoP key: it only works together with a proof signed by that key."
                : "Store the key securely; it is shown once and only reaches the one workspace you create.",
            },
            201,
          );
        } catch (error) {
          const m = (error as Error).message ?? "";
          if (m.startsWith("challenge_")) return agentError(400, "invalid_request", `Proof-of-work rejected (${m.slice(10)}). Fetch a new challenge.`);
          if (m.includes("challenge_used")) return agentError(400, "invalid_request", "This challenge was already used. Fetch a new one.");
          if (m.includes("sandbox_quota_reached")) {
            const { UNCLAIMED_SANDBOX_QUOTA } = await import("@/lib/agent/agent-protocol");
            return agentError(429, "rate_limited", `Unclaimed sandbox limit for this network reached (${UNCLAIMED_SANDBOX_QUOTA.pow[egressBucket]} live unclaimed in the pow lane). Claiming or expiring a workspace frees a slot.`);
          }
          console.error("[agent:sandbox] register failed");
          return agentError(500, "server_error", "The sandbox could not be created right now.");
        }
      },
    },
  },
});
