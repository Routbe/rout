// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ sql: vi.fn(), fediverse: vi.fn(), identity: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql }));
vi.mock("./fediverse-profile.server", () => ({ readFediverseProfile: mocks.fediverse }));
vi.mock("./identity/public-identity.server", () => ({ readPublicIdentity: mocks.identity }));
import { readPublicAliasProfile } from "./alias-profile.server";
describe("shared public alias read boundary", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.fediverse.mockResolvedValue(null);
    mocks.identity.mockResolvedValue({ realHuman: false, diditVerified: false });
  });
  it("returns no private alias data before identity or fediverse lookup", async () => {
    mocks.sql.mockResolvedValue([{ id: "owner", username: "alias", display_name: "Private", display_prefs: { publicProfile: false } }]);
    expect(await readPublicAliasProfile("alias")).toBeNull();
    expect(mocks.fediverse).not.toHaveBeenCalled();
    expect(mocks.identity).not.toHaveBeenCalled();
  });
  it.each([{ publicProfile: true }, {}])("preserves opted-in and legacy public aliases", async (prefs) => {
    mocks.sql.mockResolvedValue([{ id: "owner", username: "alias", display_prefs: prefs }]);
    expect(await readPublicAliasProfile("alias")).toMatchObject({ username: "alias" });
  });
});