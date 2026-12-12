import { createFileRoute } from "@tanstack/react-router";

/** GET /.well-known/rout-agent.json — account-less agent sandbox flow, machine-readable. */
export const Route = createFileRoute("/.well-known/rout-agent.json")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { publicOrigin } = await import("@/lib/agent/agent-auth.server");
        const o = publicOrigin(request);
        const body = {
          name: "ROUT agent sandbox",
          about: `${o}/about/ai-agents`,
          ai_manifest: `${o}/ai-manifest.json`,
          pow_challenge: { method: "GET", url: `${o}/api/v1/pow/challenge?scope=sandbox|vault|workspace`, note: "Optional lane: single-use proof-of-work for agents with a runtime (higher quota) and for heavy operations, sent as x-rout-pow-challenge + x-rout-pow-solution. The one-shot create below needs no proof-of-work." },
          zero_knowledge_handoff: { method: "POST", url: `${o}/api/v1/agent/vault`, auth: "Bearer rsk_… + proof-of-work headers (scope=vault)", details: `${o}/ai-manifest.json` },
          summary: "Build a complete ROUT workspace without any account; a human claims it within 24 hours.",
          sandbox_ttl_hours: (await import("@/lib/agent/agent-protocol")).SANDBOX_TTL_HOURS,
          one_shot_v1: {
            note: "Shortest path, no account and no proof-of-work: one request creates a quarantined workspace (nothing public before a human claims it); then edit Studio and Login-with-ROUT apps with the returned key. Quota counts live unclaimed sandboxes per network bucket; an optional scope=sandbox proof-of-work raises the ceiling.",
            pow_lane_steps: [
              { step: 1, method: "POST", url: `${o}/api/v1/agent/workspace/create`, headers: "Idempotency-Key: <uuid> (one per logical operation; a retry with the same key and body replays the same workspace/claim, secrets are not re-shown); optional X-ROUT-Compute-Proof: <challenge>:<solution> for the PoW lane; optional DPoP proof binds the key", body: { agent_name: "string ≤80", name: "string ≤120", slug_base: "optional a-z0-9-", profile: "optional, same shape as PATCH …/studio", apps: "optional, ≤3" }, returns: "agent_workspace_token (once), workspace /w/<base>-<xxxx> (private_until_claimed), claim code, claim link, QR" },
              { step: 2, method: "GET|PATCH", url: `${o}/api/v1/agent/workspace/{id}/studio`, auth: "Bearer rsk_… (or DPoP rsk_… + fresh DPoP proof)" },
              { step: 3, method: "GET|PUT", url: `${o}/api/v1/agent/developer/apps`, auth: "Bearer rsk_… (or DPoP)", note: "Apps become real OAuth clients when the human claims the workspace." },
              { step: 4, method: "POST", url: `${o}/api/agent/sandbox/claim/rotate`, auth: "Bearer rsk_… (or DPoP)", note: "Lost response or leaked claim link: mints a fresh claim link + code and kills the previous pair at once." },
            ],
          },
          mcp: `${o}/.well-known/mcp.json`,
          member_oauth: {
            note: "Agents acting for an existing member use OAuth + PKCE instead of the sandbox lane. Access tokens live at most one hour and are bound to exactly one resource (RFC 8707); a token for one resource is refused on the other. assets:write is QR codes and short links only — workspace provisioning needs workspace:create and workspace drafts need workspace:draft.",
            connect: `${o}/connect`,
            discovery: `${o}/.well-known/oauth-protected-resource`,
            resources: [`${o}/api/mcp`, `${o}/api/agent`],
            scopes: (await import("@/lib/agent/agent-scopes")).AGENT_SCOPE_DESCRIPTIONS,
          },
          auth: "Bearer sandbox key (rsk_…) from the one-shot create; never send e-mail addresses or personal data.",
          pow_lane_steps: [
            { step: 1, method: "GET", url: `${o}/api/agent/sandbox`, returns: "challenge, difficulty_bits" },
            { step: 2, method: "POST", url: `${o}/api/agent/sandbox`, body: { challenge: "string", solution: "alphanumeric; sha256(challenge+':'+solution) has difficulty_bits leading zero bits", agent_name: "string ≤80" }, returns: "sandbox_key (once)" },
            { step: 3, method: "POST", url: `${o}/api/agent/sandbox/workspace`, headers: "x-rout-pow-challenge + x-rout-pow-solution from GET /api/v1/pow/challenge?scope=workspace", body: { name: "string", slug: "3–48 a-z0-9-", description: "optional" }, returns: "claim_url, claim_code, claim_qr_svg (once)" },
            { step: 4, method: "PATCH", url: `${o}/api/agent/sandbox/profile`, body: { displayName: "", tagline: "", theme: "", cardStyle: "", blocks: [{ id: "", kind: "link|text|heading|divider|contact|social", label: "", value: "" }], displayPrefs: {} } },
            { step: 5, method: "PUT", url: `${o}/api/agent/sandbox/apps`, body: { apps: [{ name: "", redirect_uris: ["https://…"], scopes: ["openid", "profile"] }] } },
            { step: 6, method: "GET", url: `${o}/api/agent/sandbox/workspace`, returns: "draft, apps" },
            { step: 7, action: "Give the human the claim_url, the QR code or the claim_code. They claim via Profile → Personal → gear next to 'New workspace' → Claim workspace." },
          ],
          limits: (await import("@/lib/agent/agent-protocol")).sandboxLimits(),
        };
        return new Response(JSON.stringify(body, null, 2), {
          headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" },
        });
      },
    },
  },
});
