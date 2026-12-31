// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ access: vi.fn(), sql: vi.fn() }));
vi.mock("@tanstack/react-start", () => ({ createServerFn: () => {
  const chain = { middleware: () => chain, inputValidator: () => chain, handler: (h: unknown) => h }; return chain;
} }));
vi.mock("@/lib/auth/middleware", () => ({ requireAuth: {} }));
vi.mock("./entitlement.server", () => ({ assertBlueskyAccess: mocks.access }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql }));
vi.mock("@/lib/security/ssrf-guard.server", () => ({ pinnedOutboundFetch: (url: string, init?: RequestInit) => fetch(url, init) }));
import { linkBlueskyHandle } from "./subdomain.functions";
import { handleAtprotoDidRequest, writeBlueskyIdentity, writeSubdomainSettings } from "./subdomain.server";
const invoke = linkBlueskyHandle as unknown as (arg: { data: { handle: string }; context: { userId: string } }) => Promise<unknown>;
describe("Bluesky entitlement on every identity path", () => {
  beforeEach(() => { vi.clearAllMocks(); mocks.access.mockResolvedValue({}); mocks.sql.mockResolvedValue([]); });
  afterEach(() => vi.unstubAllGlobals());
  it("refuses an unentitled direct action before resolution or persistence", async () => {
    mocks.access.mockRejectedValue(new Error("NOT_ENTITLED")); const fetcher = vi.fn(); vi.stubGlobal("fetch", fetcher);
    await expect(invoke({ data: { handle: "alice.bsky.social" }, context: { userId: "member" } })).rejects.toThrow("NOT_ENTITLED");
    expect(fetcher).not.toHaveBeenCalled(); expect(mocks.sql).not.toHaveBeenCalled();
  });
  it("allows an eligible identity to resolve and save", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ did: "did:plc:alice" })));
    expect(await invoke({ data: { handle: "alice.bsky.social" }, context: { userId: "member" } })).toMatchObject({ ok: true });
    expect(mocks.sql).toHaveBeenCalledOnce();
  });
  it("blocks direct helper writes and the alternative settings path", async () => {
    mocks.access.mockRejectedValue(new Error("NOT_ENTITLED"));
    await expect(writeBlueskyIdentity("member", "alice.bsky.social", "did:plc:alice")).rejects.toThrow("NOT_ENTITLED");
    await expect(writeSubdomainSettings("member", { enabled: true, target: "bluesky", did: null })).rejects.toThrow("NOT_ENTITLED");
    await expect(writeSubdomainSettings("member", { enabled: true, target: "rout_profile", did: "did:plc:alice" })).rejects.toThrow("NOT_ENTITLED");
    expect(mocks.sql).not.toHaveBeenCalled();
  });
  it("does not require Bluesky access to disable an identity", async () => {
    await writeSubdomainSettings("member", { enabled: false, target: "rout_profile", did: null });
    expect(mocks.access).not.toHaveBeenCalled(); expect(mocks.sql).toHaveBeenCalledOnce();
  });
  it("does not publish an existing DID after eligibility is revoked", async () => {
    mocks.sql.mockResolvedValue([{ id: "member", bluesky_did: "did:plc:alice" }]); mocks.access.mockRejectedValue(new Error("NOT_ENTITLED"));
    const response = await handleAtprotoDidRequest(new Request("https://alice.r.rout.be/.well-known/atproto-did", { headers: { host: "alice.r.rout.be" } }));
    expect(response?.status).toBe(404);
    expect(await response?.text()).not.toContain("did:plc:alice");
  });
});