import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  currentUser: vi.fn(),
  assertAdminRole: vi.fn(),
  hasDatabase: vi.fn(() => false),
  sql: vi.fn(),
}));
vi.mock("@/lib/auth/session.server", () => ({ currentUser: mocks.currentUser }));
vi.mock("@/lib/admin.server", () => ({ assertAdminRole: mocks.assertAdminRole }));
vi.mock("@/shared/platform/neon", () => ({ hasDatabase: mocks.hasDatabase, sql: mocks.sql }));
vi.mock("@/emails/send.server", () => ({ isMailConfigured: () => true, sendMail: vi.fn() }));
vi.mock("@/shared/lib/app-mode", () => ({ appMode: () => "test" }));

// Real composition root: the route reaches the session through SessionAuthPort.
import "@/lib/composition/admin-ports.server";
import { Route } from "@/routes/api_.admin.mail-check";

const sessionUser = (id: string) => ({
  id,
  email: `${id}@example.eu`,
  emailConfirmedAt: null,
  userMetadata: {},
  appMetadata: {},
  createdAt: "2026-01-01T00:00:00Z",
  lastSignInAt: null,
});

const get = () => (Route.options as unknown as { server: { handlers: { GET: () => Promise<Response> } } }).server.handlers.GET();

describe("admin mail diagnostics", () => {
  beforeEach(() => {
    mocks.currentUser.mockReset();
    mocks.assertAdminRole.mockReset();
    mocks.hasDatabase.mockReturnValue(false);
  });

  it("returns 401 without a session", async () => {
    mocks.currentUser.mockResolvedValue(null);
    expect((await get()).status).toBe(401);
  });

  it("returns 403 for a signed-in non-admin", async () => {
    mocks.currentUser.mockResolvedValue(sessionUser("member-1"));
    mocks.assertAdminRole.mockRejectedValue(new Error("forbidden"));
    expect((await get()).status).toBe(403);
  });

  it("returns diagnostics only after the admin check", async () => {
    mocks.currentUser.mockResolvedValue(sessionUser("admin-1"));
    mocks.assertAdminRole.mockResolvedValue(undefined);
    const response = await get();
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(mocks.assertAdminRole).toHaveBeenCalledWith("admin-1");
  });
});
