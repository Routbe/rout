// @vitest-environment node
/**
 * Every agent-facing manifest states the 6B phase-2 scope split the same
 * way: assets:write is QR codes and short links only, workspace
 * provisioning is workspace:create, workspace drafts are
 * workspace:draft. Guards llms.txt, llms-full.txt,
 * /.well-known/rout-agent.json, MCP discovery/instructions and the MCP
 * tool descriptions against drifting back to the pre-split wording.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AGENT_SCOPE_DESCRIPTIONS, AGENT_SCOPES } from "./agent-scopes";
import { mcpDiscovery } from "./mcp-discovery";
import { findTool } from "@/lib/mcp-server/protocol";

const read = (file: string) => readFileSync(file, "utf8");

describe("agent manifest scope sync", () => {
  it("canonical scope descriptions carry the narrowing", () => {
    expect(AGENT_SCOPES).toEqual([
      "workspace:draft",
      "workspace:create",
      "profile:draft",
      "assets:write",
      "identity:read_public",
    ]);
    expect(AGENT_SCOPE_DESCRIPTIONS["assets:write"]).toContain("Not workspace provisioning");
    expect(AGENT_SCOPE_DESCRIPTIONS["workspace:create"]).toContain("staging workspace");
    expect(AGENT_SCOPE_DESCRIPTIONS["workspace:draft"]).toContain("workspace drafts");
  });

  it("llms.txt and llms-full.txt name workspace:create/workspace:draft and narrow assets:write", () => {
    const llms = read("src/content/seo/llms.txt");
    expect(llms).toContain("workspace:draft, workspace:create, profile:draft, assets:write");
    expect(llms).toContain("assets:write covers QR codes and short links only");
    expect(llms).toContain("provisioning a staging workspace needs workspace:create");

    const full = read("src/content/seo/llms-full.txt");
    expect(full).toContain("| `assets:write` | Create QR codes and short links only");
    expect(full).toContain("| `workspace:create` | Provision a 24-hour staging workspace");
    expect(full).toContain("| `workspace:draft` |");
    expect(full).toContain("### rout_provision_workspace (`workspace:create`)");
    expect(full).not.toContain("rout_provision_workspace (`assets:write`)");
    expect(full).not.toContain("short links; provision a 24-hour staging workspace");
  });

  it("/.well-known/rout-agent.json publishes the member OAuth scopes from the canonical table", () => {
    const route = read("src/routes/[.]well-known.rout-agent[.]json.ts");
    expect(route).toContain("member_oauth");
    expect(route).toContain("AGENT_SCOPE_DESCRIPTIONS");
    expect(route).toContain("assets:write is QR codes and short links only");
    expect(route).toContain("workspace:create");
    expect(route).toContain("workspace:draft");
  });

  it("MCP discovery, instructions and tool descriptions agree", () => {
    const discovery = mcpDiscovery("https://rout.be");
    expect(discovery.authentication.member).toContain("assets:write (QR/links only)");
    expect(discovery.authentication.member).toContain("workspace:draft, workspace:create");

    const mcpRoute = read("src/routes/api_.mcp.ts");
    expect(mcpRoute).toContain("assets:write (QR codes and short links only");
    expect(mcpRoute).toContain("rout_provision_workspace needs workspace:create");
    expect(mcpRoute).toContain("profile:draft or workspace:draft");

    expect(findTool("rout_generate_qr")?.scope).toBe("assets:write");
    expect(findTool("rout_generate_qr")?.description).toContain("short links only");
    expect(findTool("rout_provision_workspace")?.scope).toBe("workspace:create");
    expect(findTool("rout_create_draft")?.scope).toBe("profile:draft");
  });
});
