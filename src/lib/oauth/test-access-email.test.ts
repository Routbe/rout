import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ sql: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql, withDbContext: vi.fn() }));

import { userMayUseClient, type OAuthClient } from "./provider.server";

const client = { clientId: "rout_test", publishingStatus: "testing" } as OAuthClient;
const user = { id: "user-1", email: "person@example.com", emailConfirmedAt: null };

describe("OAuth testing access", () => {
  beforeEach(() => mocks.sql.mockReset());

  it("refuses an invited test user whose email is not confirmed", async () => {
    expect(await userMayUseClient(client, user)).toBe(false);
    expect(mocks.sql).not.toHaveBeenCalled();
  });

  it("checks database eligibility only after email confirmation", async () => {
    mocks.sql.mockResolvedValue([{ ok: true }]);
    expect(await userMayUseClient(client, { ...user, emailConfirmedAt: "2026-12-02T10:00:00Z" })).toBe(true);
    expect(mocks.sql).toHaveBeenCalledTimes(1);
  });

  it("fails closed when the eligibility lookup has no positive answer", async () => {
    mocks.sql.mockResolvedValue([]);
    expect(await userMayUseClient(client, { ...user, emailConfirmedAt: "2026-12-02T10:00:00Z" })).toBe(false);
  });
});
