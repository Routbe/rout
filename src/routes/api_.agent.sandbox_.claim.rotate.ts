import { createFileRoute } from "@tanstack/react-router";

/**
 * POST /api/agent/sandbox/claim/rotate (Bearer rsk_… or DPoP) — rotate the
 * claim link + code. The previous pair dies at once; the fresh pair is shown
 * once. Recovery path for a lost create response or a leaked claim link:
 * secrets are never stored, so rotation is how a new pair is minted.
 */
export const Route = createFileRoute("/api_/agent/sandbox_/claim/rotate")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const { authenticateSandbox, rotateClaim, claimQrSvg } = await import("@/lib/agent/agent-sandbox.server");
        const ctx = await authenticateSandbox(request);
        if (ctx instanceof Response) return ctx;
        const { agentError, agentOk } = await import("@/lib/agent/responses");
        if (!ctx.workspaceId) return agentError(404, "not_found", "This sandbox has no workspace yet, so there is no claim to rotate.");
        try {
          const rotated = await rotateClaim(ctx);
          const { publicOrigin } = await import("@/lib/agent/agent-auth.server");
          const { claimUrl } = await import("@/lib/agent/agent-claims");
          const { SANDBOX_TTL_HOURS } = await import("@/lib/agent/agent-protocol");
          const url = claimUrl(publicOrigin(request), rotated.claimToken);
          const svg = await claimQrSvg(url);
          return agentOk({
            workspace_id: rotated.workspaceId,
            slug: rotated.slug,
            expires_at: rotated.expiresAt,
            rotations: rotated.rotations,
            claim_url: url,
            claim_code: rotated.claimCode,
            claim_qr_svg: `data:image/svg+xml;base64,${btoa(svg)}`,
            human_steps: [
              "Open the claim link, or:",
              "In ROUT: Profile → Personal → the gear icon next to “New workspace” → Claim workspace.",
              "Scan the QR code or type the claim code, then sign in and confirm.",
            ],
            note: `Shown once. The previous claim link and code are dead. Single-use; expires with the sandbox (${SANDBOX_TTL_HOURS} h). Nothing is public until claimed.`,
          });
        } catch (error) {
          const m = (error as Error).message ?? "";
          if (m.includes("sandbox_claimed")) return agentError(400, "invalid_request", "This workspace is already claimed or expired; its claim can no longer rotate.");
          if (m.includes("sandbox_invalid")) return agentError(404, "not_found", "This sandbox has no live unclaimed workspace.");
          console.error("[agent:sandbox] claim rotate failed");
          return agentError(500, "server_error", "The claim could not be rotated right now.");
        }
      },
    },
  },
});
