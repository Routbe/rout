/**
 * Agent scopes for the Agentic Web. Pure and browser-safe.
 *
 * Zero-trust rules:
 * - Agent scopes are delegated by a human on the consent screen and travel
 *   only in short-lived OAuth access tokens (at most AGENT_TOKEN_TTL_MAX_S).
 * - client_credentials (machine) tokens can never carry them: an agent
 *   always acts for a person who said yes. A personal access token
 *   (rout_pat_, db/0322) may carry them only because the person issued it
 *   themselves, with mandatory expiry and a global kill-switch.
 * - `identity:read_public` reads public verification status only — never
 *   identity relays, forwarding addresses or legal names.
 */
/**
 * Class-1 scopes (blueprint §6.1, binding vocabulary): freely delegable,
 * consent with safe defaults, agent token at most one hour, server-side
 * budgets next to the scope. `assets:write` was narrowed in 6B phase 2:
 * workspace provisioning moved to `workspace:create`; assets:write is
 * QR codes and short links only. Class 2 (passkey step-up) and class 3
 * (never delegable) actions have no scope at all by design.
 */
export const AGENT_SCOPES = [
  "workspace:draft",
  "workspace:create",
  "profile:draft",
  "assets:write",
  "identity:read_public",
] as const;
export type AgentScope = (typeof AGENT_SCOPES)[number];

/** Hard ceiling for an access token that carries any agent scope (1 hour). */
export const AGENT_TOKEN_TTL_MAX_S = 60 * 60;

export function isAgentScope(scope: string): scope is AgentScope {
  return (AGENT_SCOPES as readonly string[]).includes(scope);
}

/** Token lifetime for a grant: agent grants are capped at one hour. */
export function agentTokenTtl(clientTtl: number, scopes: readonly string[]): number {
  return scopes.some(isAgentScope) ? Math.min(clientTtl, AGENT_TOKEN_TTL_MAX_S) : clientTtl;
}

/** What an agent may do with each scope, for docs, manifests and consent copy. */
export const AGENT_SCOPE_DESCRIPTIONS: Record<AgentScope, string> = {
  "workspace:draft": "Edit workspace drafts only; publishing always stays a human action.",
  "workspace:create": "Create a staging workspace the human then claims; nothing goes public before the claim.",
  "profile:draft": "Prepare profile drafts; publishing always stays a human action.",
  "assets:write": "Create QR codes and short links in the member's account, within their plan limits. Not workspace provisioning.",
  "identity:read_public": "Read public verification status (verified human yes/no). Never identity relays or legal names.",
};
