import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => {
  const sql = vi.fn();
  return { sql, query: vi.fn() };
});
vi.mock("@/shared/platform/neon", () => {
  Object.assign(mocks.sql, { query: mocks.query });
  return { sql: mocks.sql };
});
vi.mock("@/lib/indexnow/indexnow.server", () => ({ notifyRootProfilePublished: vi.fn() }));

import { patchProfileDraft, publishProfileDraft, saveProfileDraft } from "./profile-drafts.server";

const userId = "123e4567-e89b-42d3-a456-426614174000";
const payload = { username: "anna" } as never;

describe("verified profile draft access", () => {
  beforeEach(() => {
    mocks.sql.mockReset();
    mocks.query.mockReset();
  });

  it("refuses a verified draft save before the account qualifies", async () => {
    mocks.sql.mockResolvedValue([{ verified: false, status: "active", is_paid: false }]);
    await expect(saveProfileDraft(userId, "verified", payload, 0)).rejects.toThrow("verified_profile_required");
    expect(mocks.query).not.toHaveBeenCalled();
  });

  it("refuses verified patches and publication before qualification", async () => {
    mocks.sql.mockResolvedValue([{ verified: false, status: "active", is_paid: true }]);
    await expect(patchProfileDraft(userId, "verified", { fields: { displayName: "Anna" } })).rejects.toThrow("verified_profile_required");
    await expect(publishProfileDraft(userId, "verified", 1)).rejects.toThrow("verified_profile_required");
    expect(mocks.query).not.toHaveBeenCalled();
  });

  it("allows a verified active member to save", async () => {
    mocks.sql.mockResolvedValue([{ verified: true, status: "active", is_paid: false }]);
    mocks.query.mockResolvedValue([{ revision: 2, published_revision: 1, updated_at: null, published_at: null }]);
    await expect(saveProfileDraft(userId, "verified", payload, 1)).resolves.toMatchObject({ draftRevision: 2, publishedRevision: 1 });
  });

  it("does not apply the verified-profile gate to an alias", async () => {
    mocks.query.mockResolvedValue([{ revision: 2, published_revision: 1, updated_at: null, published_at: null }]);
    await expect(saveProfileDraft(userId, "alias", payload, 1)).resolves.toMatchObject({ draftRevision: 2 });
    expect(mocks.sql).not.toHaveBeenCalled();
  });
});
