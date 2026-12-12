/**
 * 6B phase 2 — OAuth main entrance for agents (blueprint §3 + §6).
 * Pure and browser-safe: PRM documents, RFC 8707 resource validation,
 * CIMD/DCR client-metadata validation and the server-side budget table.
 * Fetching, caching and persistence live in cimd.server.ts / db/0319.
 */
import { AGENT_SCOPES, isAgentScope } from "@/lib/agent/agent-scopes";
import { validateClientJwks, type ClientJwk } from "./device-flow";

/**
 * Scopes a dynamically registered client (CIMD or DCR) may ever hold:
 * class-1 agent scopes only, plus openid and offline_access — the latter
 * is persistence of that same class-1 grant (rotating refresh), never an
 * extra data or action scope, and it is shown on the consent screen.
 */
export const DYNAMIC_CLIENT_SCOPES: readonly string[] = [
  "openid",
  "offline_access",
  ...AGENT_SCOPES,
];

/** The two protected resources an agent token can be bound to (RFC 8707). */
export type AgentResourcePath = "/api/mcp" | "/api/agent";
export function agentResources(issuer: string): string[] {
  const iss = issuer.replace(/\/+$/, "");
  return [`${iss}/api/mcp`, `${iss}/api/agent`];
}

export function isAgentResource(resource: string, issuer: string): boolean {
  return agentResources(issuer).includes(resource);
}

export type ResourceDecision =
  | { ok: true; resource: string | null }
  | { ok: false; error: "invalid_target"; description: string };

/**
 * RFC 8707: an agent-scope grant must name exactly one of ROUT's agent
 * resources; the token then carries it as `aud` next to the client_id and
 * every agent/MCP route refuses a token bound to the other resource.
 * Non-agent (OIDC) grants may omit `resource`; if present it must still
 * be a known resource — never an arbitrary audience.
 */
export function validateResource(
  resource: string | null | undefined,
  scopes: readonly string[],
  issuer: string,
): ResourceDecision {
  const value = resource?.trim() ? resource.trim() : null;
  if (value !== null && !isAgentResource(value, issuer)) {
    return {
      ok: false,
      error: "invalid_target",
      description: `resource must be one of: ${agentResources(issuer).join(", ")}`,
    };
  }
  if (value === null && scopes.some(isAgentScope)) {
    return {
      ok: false,
      error: "invalid_target",
      description:
        "Agent scopes require a resource parameter (RFC 8707): /api/mcp or /api/agent on this issuer.",
    };
  }
  return { ok: true, resource: value };
}

/** Audiences of a verified token, whether `aud` was a string or an array. */
export function audiencesOf(aud: unknown): string[] {
  if (typeof aud === "string" && aud) return [aud];
  if (Array.isArray(aud))
    return aud.filter((a): a is string => typeof a === "string" && a.length > 0);
  return [];
}

/**
 * Token-passthrough is forbidden: an agent token works only on the
 * resource it was bound to. Legacy tokens without a resource audience
 * (pre-0319, zero active users) are refused on agent routes.
 */
export function audienceAllows(audiences: readonly string[], expectedResource: string): boolean {
  return audiences.includes(expectedResource);
}

/** RFC 9728 protected-resource metadata for one resource path. */
export function protectedResourceMetadata(origin: string, resourcePath: AgentResourcePath) {
  const iss = origin.replace(/\/+$/, "");
  return {
    resource: `${iss}${resourcePath}`,
    authorization_servers: [iss],
    scopes_supported: [...AGENT_SCOPES],
    bearer_methods_supported: ["header"],
    resource_documentation: `${iss}/dev/ai-mcp`,
  };
}

/** RFC 9728 §5.1 challenge: point clients at the PRM document, not OIDC discovery. */
export function wwwAuthenticate(
  origin: string,
  scope?: string,
  resourcePath: AgentResourcePath = "/api/mcp",
): string {
  const iss = origin.replace(/\/+$/, "");
  const parts = [
    `Bearer resource_metadata="${iss}/.well-known/oauth-protected-resource${resourcePath}"`,
    `error="invalid_token"`,
  ];
  if (scope) parts.push(`scope="${scope}"`);
  return parts.join(", ");
}

/* ---------------------------------------------------------- CIMD / DCR -- */

export type DynamicClient = {
  clientId: string;
  name: string;
  logoUrl: string | null;
  homepageUrl: string | null;
  redirectUris: string[];
  scopes: string[];
  /** Phase 3: public PKCE client, or private_key_jwt with inline keys. */
  tokenEndpointAuthMethod: "none" | "private_key_jwt";
  jwks: { keys: ClientJwk[] } | null;
  grantTypes: string[];
};

export type DynamicClientDecision =
  { ok: true; client: DynamicClient } | { ok: false; error: string };

const MAX_REDIRECT_URIS = 10;

function validRedirectUri(uri: unknown): uri is string {
  if (typeof uri !== "string" || uri.length < 8 || uri.length > 2000) return false;
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  // Native-app loopback redirects (RFC 8252) are the only http exception.
  return url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
}

function cleanHttpsUrl(value: unknown, max = 500): string | null {
  if (typeof value !== "string" || value.length > max) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password ? value : null;
  } catch {
    return null;
  }
}

function validateDynamicClient(input: {
  clientId: string;
  name: unknown;
  logoUrl: unknown;
  homepageUrl: unknown;
  redirectUris: unknown;
  scopes: unknown;
  grantTypes: unknown;
  responseTypes: unknown;
  tokenEndpointAuthMethod: unknown;
  jwks?: unknown;
}): DynamicClientDecision {
  const name = typeof input.name === "string" ? input.name.trim() : "";
  if (!name || name.length > 80)
    return { ok: false, error: "client_name is required (1-80 characters)" };
  if (
    !Array.isArray(input.redirectUris) ||
    input.redirectUris.length < 1 ||
    input.redirectUris.length > MAX_REDIRECT_URIS
  ) {
    return { ok: false, error: `redirect_uris must list 1-${MAX_REDIRECT_URIS} URIs` };
  }
  if (!input.redirectUris.every(validRedirectUri)) {
    return {
      ok: false,
      error: "redirect_uris must be https (or http loopback), without fragment or credentials",
    };
  }
  const redirectUris = [...new Set(input.redirectUris as string[])];
  const grantTypes = Array.isArray(input.grantTypes) ? input.grantTypes : ["authorization_code"];
  const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
  if (
    !grantTypes.every(
      (g) => g === "authorization_code" || g === "refresh_token" || g === DEVICE_GRANT,
    )
  ) {
    return {
      ok: false,
      error: "grant_types may only contain authorization_code, refresh_token and the device_code grant",
    };
  }
  const responseTypes = Array.isArray(input.responseTypes) ? input.responseTypes : ["code"];
  if (!responseTypes.every((r) => r === "code")) {
    return { ok: false, error: "response_types may only contain code" };
  }
  // No secret is ever issued on this path: public PKCE client, or
  // private_key_jwt with inline public keys (phase 3). jwks_uri is not
  // fetched — a client that cannot inline keys stays public.
  const authMethod = input.tokenEndpointAuthMethod ?? "none";
  if (authMethod !== "none" && authMethod !== "private_key_jwt") {
    return {
      ok: false,
      error: "token_endpoint_auth_method must be none (public client, PKCE required) or private_key_jwt with inline jwks",
    };
  }
  let jwks: DynamicClient["jwks"] = null;
  if (authMethod === "private_key_jwt") {
    const checked = validateClientJwks(input.jwks);
    if (!checked.ok) return { ok: false, error: checked.error };
    jwks = checked.jwks;
  } else if (input.jwks !== undefined && input.jwks !== null) {
    return { ok: false, error: "jwks is only accepted with token_endpoint_auth_method private_key_jwt" };
  }
  const requested =
    typeof input.scopes === "string"
      ? input.scopes.split(" ").filter(Boolean)
      : Array.isArray(input.scopes)
        ? input.scopes.filter((s): s is string => typeof s === "string")
        : [];
  const scopes = [...new Set(requested)];
  const offending = scopes.find((s) => !DYNAMIC_CLIENT_SCOPES.includes(s));
  if (offending) {
    return {
      ok: false,
      error: `scope not allowed for dynamic registration: ${offending} (class-1 only)`,
    };
  }
  if (!scopes.includes("openid")) scopes.unshift("openid");
  return {
    ok: true,
    client: {
      clientId: input.clientId,
      name,
      logoUrl: cleanHttpsUrl(input.logoUrl),
      homepageUrl: cleanHttpsUrl(input.homepageUrl),
      redirectUris,
      scopes,
      tokenEndpointAuthMethod: authMethod,
      jwks,
      grantTypes: grantTypes as string[],
    },
  };
}

/**
 * Client ID Metadata Document: the client_id IS the https URL of the
 * document, and the document must claim exactly that client_id. Name and
 * logo are self-reported — the consent screen says so.
 */
export function parseCimdDocument(doc: unknown, clientIdUrl: string): DynamicClientDecision {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return { ok: false, error: "metadata document is not a JSON object" };
  }
  const d = doc as Record<string, unknown>;
  if (d["client_id"] !== clientIdUrl) {
    return { ok: false, error: "client_id in the metadata document does not match its URL" };
  }
  return validateDynamicClient({
    clientId: clientIdUrl,
    name: d["client_name"],
    logoUrl: d["logo_uri"],
    homepageUrl: d["client_uri"],
    redirectUris: d["redirect_uris"],
    scopes: d["scope"],
    grantTypes: d["grant_types"],
    responseTypes: d["response_types"],
    tokenEndpointAuthMethod: d["token_endpoint_auth_method"],
    jwks: d["jwks"],
  });
}

/** RFC 7591 dynamic registration, narrowed to the blueprint fallback. */
export function validateDcrRequest(body: unknown, newClientId: string): DynamicClientDecision {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "registration request is not a JSON object" };
  }
  const d = body as Record<string, unknown>;
  return validateDynamicClient({
    clientId: newClientId,
    name: d["client_name"],
    logoUrl: d["logo_uri"],
    homepageUrl: d["client_uri"],
    redirectUris: d["redirect_uris"],
    scopes: d["scope"],
    grantTypes: d["grant_types"],
    responseTypes: d["response_types"],
    tokenEndpointAuthMethod: d["token_endpoint_auth_method"],
    jwks: d["jwks"],
  });
}

export function isCimdClientId(clientId: string): boolean {
  if (clientId.length > 500) return false;
  try {
    const url = new URL(clientId);
    return url.protocol === "https:" && !url.username && !url.password && !url.hash;
  } catch {
    return false;
  }
}

/* -------------------------------------------------------------- budgets -- */

/**
 * Server-side budgets next to scopes (blueprint §6.2): a scope says what,
 * a budget says how much. Enforced atomically in db/0319
 * (rout_agent_budget_consume) per member + client; answers carry
 * 429 + Retry-After + budget headers so agents back off.
 */
export const AGENT_BUDGETS = {
  mutation: { limit: 60, windowSeconds: 3600 },
  workspace_create: { limit: 5, windowSeconds: 86400 },
} as const;
export type AgentBudgetKind = keyof typeof AGENT_BUDGETS;
