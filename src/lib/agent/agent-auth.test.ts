// @vitest-environment node
/**
 * RFC 8707 audience binding at the agent gate. The expected resource is
 * stated by the matched route/handler ("/api/agent" for the direct
 * routes, "/api/mcp" for MCP tools/call delegation), never by a client
 * header: an MCP-bound token presented directly to /api/agent/* with a
 * spoofed x-rout-via: mcp header must be refused fail-closed.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api-guard.server", () => ({ guardRequest: () => null }));
vi.mock("@/shared/platform/neon", () => ({
  withDbContext: (_ctx: unknown, fn: () => unknown) => fn(),
  sql: async () => [{ disabled: false }],
}));
vi.mock("@/lib/oauth/provider.server", () => ({
  OAuthError: class OAuthError extends Error {},
  issuer: () => "https://rout.be",
  verifyAccessToken: async (token: string) => ({
    userId: "user-1",
    clientId: "client-1",
    scopes: ["assets:write", "workspace:create"],
    audiences:
      token === "mcp-token"
        ? ["client-1", "https://rout.be/api/mcp"]
        : token === "agent-token"
          ? ["client-1", "https://rout.be/api/agent"]
          : ["client-1"],
  }),
}));

import { authenticateAgent } from "./agent-auth.server";

function request(token: string, via?: string): Request {
  return new Request("https://rout.be/api/agent/links", {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      ...(via ? { "x-rout-via": via } : {}),
    },
  });
}

describe("authenticateAgent audience binding", () => {
  it("refuses an MCP-bound token on the agent resource even with spoofed x-rout-via: mcp", async () => {
    const result = await authenticateAgent(
      request("mcp-token", "mcp"),
      "assets:write",
      "/api/agent",
    );
    expect(result).toBeInstanceOf(Response);
    const res = result as Response;
    expect(res.status).toBe(401);
    expect(await res.text()).toContain("not bound to https://rout.be/api/agent");
    expect(res.headers.get("www-authenticate")).toContain(
      "https://rout.be/.well-known/oauth-protected-resource/api/agent",
    );
  });

  it("accepts the same MCP-bound token when the MCP handler states /api/mcp", async () => {
    const result = await authenticateAgent(request("mcp-token"), "assets:write", "/api/mcp");
    expect(result).not.toBeInstanceOf(Response);
    expect(result).toMatchObject({ userId: "user-1", clientId: "client-1" });
  });

  it("ignores x-rout-via in both directions: agent token stays valid on /api/agent", async () => {
    const result = await authenticateAgent(
      request("agent-token", "mcp"),
      "assets:write",
      "/api/agent",
    );
    expect(result).not.toBeInstanceOf(Response);
  });

  it("refuses an agent-bound token on the MCP resource and legacy tokens without a resource audience", async () => {
    const cross = await authenticateAgent(
      request("agent-token", "agent"),
      "assets:write",
      "/api/mcp",
    );
    expect(cross).toBeInstanceOf(Response);
    expect((cross as Response).status).toBe(401);
    const legacy = await authenticateAgent(
      request("legacy-token", "mcp"),
      "assets:write",
      "/api/agent",
    );
    expect(legacy).toBeInstanceOf(Response);
    expect((legacy as Response).status).toBe(401);
  });

  it("no code path selects the audience from the x-rout-via header", () => {
    for (const file of ["src/lib/agent/agent-auth.server.ts", "src/routes/api_.mcp.ts"]) {
      const source = readFileSync(file, "utf8");
      expect(source).not.toContain('"x-rout-via"');
      expect(source).not.toContain('headers.get("x-rout-via")');
    }
    // The direct agent routes state /api/agent; MCP delegation states /api/mcp.
    for (const file of [
      "src/routes/api_.agent.identity.ts",
      "src/routes/api_.agent.links.ts",
      "src/routes/api_.agent.profile.draft.ts",
      "src/routes/api_.agent.workspaces.ts",
    ]) {
      expect(readFileSync(file, "utf8")).toContain('"/api/agent"');
    }
    expect(readFileSync("src/routes/api_.mcp.ts", "utf8")).toContain('handler(inner, "/api/mcp")');
  });
});
