// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ payload: vi.fn(), render: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({ createFileRoute: () => (options: unknown) => ({ options }) }));
vi.mock("@/lib/wallet/wallet-payload.server", () => ({ generateWalletPayload: mocks.payload, walletOrigin: () => "https://rout.be" }));
vi.mock("@/lib/wallet/wallet-art", () => ({ walletHeroSvg: () => "<svg/>" }));
vi.mock("@/lib/og-render.server", () => ({ svgToPng: mocks.render }));
import { Route } from "@/routes/api_.wallet.render.$cardId.hero[.]png";
const handler = (Route as unknown as { options: { server: { handlers: { GET: (arg: { params: { cardId: string } }) => Promise<Response> } } } }).options.server.handlers.GET;
describe("wallet hero publication revocation", () => {
  beforeEach(() => {
    vi.clearAllMocks(); mocks.payload.mockResolvedValue({ handle: "alias", space: "alias", displayName: "Public" });
    mocks.render.mockResolvedValue(new Uint8Array([137, 80, 78, 71]));
  });
  it("rechecks publication after an image request instead of freezing consent in a cache", async () => {
    const first = await handler({ params: { cardId: "u-alias" } });
    expect(first.status).toBe(200); expect(first.headers.get("cache-control")).toBe("private, no-store");
    mocks.payload.mockResolvedValue(null);
    const revoked = await handler({ params: { cardId: "u-alias" } });
    expect(revoked.status).toBe(404); expect(revoked.headers.get("cache-control")).toBe("private, no-store");
    expect(mocks.payload).toHaveBeenCalledTimes(2); expect(mocks.render).toHaveBeenCalledOnce();
  });
});