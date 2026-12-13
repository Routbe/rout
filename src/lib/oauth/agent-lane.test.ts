// @vitest-environment node
/**
 * 6B phase 2 pure policy: RFC 9728 PRM, RFC 8707 resource/audience
 * binding, CIMD/DCR validation (class-1 only, exact redirects, public
 * clients) and the budget table. SSRF fetch defence itself lives in
 * cimd.server.ts on top of validateOutboundUrl; the validation-layer
 * negatives are pinned here.
 */
import { describe, expect, it } from "vitest";
import {
  AGENT_BUDGETS,
  audienceAllows,
  audiencesOf,
  isCimdClientId,
  parseCimdDocument,
  protectedResourceMetadata,
  validateDcrRequest,
  validateResource,
  wwwAuthenticate,
} from "./agent-lane";

const ISS = "https://rout.be";

describe("RFC 9728 protected-resource metadata", () => {
  it("names the resource, authorization server and class-1 scopes", () => {
    const prm = protectedResourceMetadata(ISS, "/api/mcp");
    expect(prm.resource).toBe("https://rout.be/api/mcp");
    expect(prm.authorization_servers).toEqual([ISS]);
    expect(prm.scopes_supported).toEqual([
      "workspace:draft",
      "workspace:create",
      "profile:draft",
      "assets:write",
      "identity:read_public",
    ]);
    expect(prm.bearer_methods_supported).toEqual(["header"]);
  });

  it("401 challenge points at the PRM document with the needed scope", () => {
    const header = wwwAuthenticate(ISS, "workspace:create");
    expect(header).toContain(
      'resource_metadata="https://rout.be/.well-known/oauth-protected-resource/api/mcp"',
    );
    expect(header).toContain('scope="workspace:create"');
    expect(header).not.toContain("openid-configuration");
  });
});

describe("RFC 8707 resource and audience binding", () => {
  it("agent scopes require a known resource", () => {
    expect(validateResource(null, ["workspace:create"], ISS).ok).toBe(false);
    expect(validateResource("https://evil.example/api/mcp", ["workspace:create"], ISS).ok).toBe(
      false,
    );
    expect(validateResource(`${ISS}/api/mcp`, ["workspace:create"], ISS)).toEqual({
      ok: true,
      resource: `${ISS}/api/mcp`,
    });
    expect(validateResource(null, ["openid", "profile"], ISS)).toEqual({
      ok: true,
      resource: null,
    });
  });

  it("a token bound to one resource never works on the other; legacy aud is refused", () => {
    expect(audienceAllows(audiencesOf(["client-1", `${ISS}/api/mcp`]), `${ISS}/api/mcp`)).toBe(
      true,
    );
    expect(audienceAllows(audiencesOf(["client-1", `${ISS}/api/mcp`]), `${ISS}/api/agent`)).toBe(
      false,
    );
    expect(audienceAllows(audiencesOf("client-1"), `${ISS}/api/mcp`)).toBe(false);
    expect(audiencesOf(undefined)).toEqual([]);
  });
});

const CIMD_URL = "https://agent.example/oauth/client-metadata.json";
const cimdDoc = {
  client_id: CIMD_URL,
  client_name: "Example Agent",
  redirect_uris: ["https://agent.example/callback"],
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  token_endpoint_auth_method: "none",
  scope: "openid offline_access workspace:draft workspace:create",
};

describe("CIMD validation", () => {
  it("accepts a class-1 document whose client_id is its own URL", () => {
    const r = parseCimdDocument(cimdDoc, CIMD_URL);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.client.scopes).toContain("workspace:create");
  });

  it("refuses client_id mismatch, non-class-1 scopes, confidential clients and bad redirects", () => {
    expect(
      parseCimdDocument({ ...cimdDoc, client_id: "https://other.example/x.json" }, CIMD_URL).ok,
    ).toBe(false);
    expect(parseCimdDocument({ ...cimdDoc, scope: "openid email" }, CIMD_URL).ok).toBe(false);
    expect(
      parseCimdDocument({ ...cimdDoc, scope: "openid identity:legal_name" }, CIMD_URL).ok,
    ).toBe(false);
    expect(
      parseCimdDocument({ ...cimdDoc, token_endpoint_auth_method: "client_secret_post" }, CIMD_URL)
        .ok,
    ).toBe(false);
    expect(
      parseCimdDocument({ ...cimdDoc, redirect_uris: ["http://agent.example/cb"] }, CIMD_URL).ok,
    ).toBe(false);
    expect(
      parseCimdDocument({ ...cimdDoc, redirect_uris: ["https://agent.example/cb#frag"] }, CIMD_URL)
        .ok,
    ).toBe(false);
    expect(
      parseCimdDocument({ ...cimdDoc, grant_types: ["client_credentials"] }, CIMD_URL).ok,
    ).toBe(false);
    expect(parseCimdDocument("not an object", CIMD_URL).ok).toBe(false);
  });

  it("only https URLs without credentials or fragment count as CIMD client_ids", () => {
    expect(isCimdClientId(CIMD_URL)).toBe(true);
    expect(isCimdClientId("http://agent.example/meta.json")).toBe(false);
    expect(isCimdClientId("https://user:pass@agent.example/meta.json")).toBe(false);
    expect(isCimdClientId("rout_dcr_abc")).toBe(false);
  });
});

describe("DCR fallback validation", () => {
  it("registers class-1 public clients, loopback http allowed for native apps", () => {
    const r = validateDcrRequest(
      {
        client_name: "Local Agent",
        redirect_uris: ["http://127.0.0.1:8765/callback"],
        scope: "workspace:draft",
      },
      "rout_dcr_test",
    );
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.client.scopes).toEqual(["openid", "workspace:draft"]);
  });

  it("refuses anything beyond class-1", () => {
    const base = { client_name: "X", redirect_uris: ["https://x.example/cb"] };
    expect(validateDcrRequest({ ...base, scope: "openid profile" }, "rout_dcr_a").ok).toBe(false);
    expect(validateDcrRequest({ ...base, redirect_uris: [] }, "rout_dcr_a").ok).toBe(false);
    expect(validateDcrRequest(null, "rout_dcr_a").ok).toBe(false);
  });
});

describe("server-side budgets", () => {
  it("pins the blueprint budget table", () => {
    expect(AGENT_BUDGETS.mutation).toEqual({ limit: 60, windowSeconds: 3600 });
    expect(AGENT_BUDGETS.workspace_create).toEqual({ limit: 5, windowSeconds: 86400 });
  });
});
