import { describe, expect, it, vi } from "vitest";
import { applyTourDraftToUser, type DraftApplyDeps } from "@/lib/tour-draft-apply.server";
import { EMPTY_TOUR_DRAFT } from "@/lib/tour-draft";

const draft = { ...EMPTY_TOUR_DRAFT, token: "tok12345", handle: "jona.test", displayName: "Jona", bio: "Hi", socials: { instagram: "@jona" } };
const NOW = 1_800_000_000_000;

function deps(over: Partial<DraftApplyDeps> = {}): DraftApplyDeps {
  return {
    readAccount: async () => ({ handle: "jona4827", createdAt: new Date(NOW - 60_000) }),
    claimHandle: vi.fn(async (_u, h) => ({ ok: true, handle: h })),
    writeProfile: vi.fn(async () => ({})),
    now: () => NOW,
    ...over,
  };
}

describe("applyTourDraftToUser", () => {
  it("applies the draft to a new account", async () => {
    const d = deps();
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("applied");
    expect(d.writeProfile).toHaveBeenCalledWith("u1", expect.objectContaining({ username: "jona.test", displayName: "Jona" }), "verified");
  });

  it("falls back to the name screen when the handle is taken, still saving other choices", async () => {
    const d = deps({ claimHandle: vi.fn(async () => ({ ok: false })) });
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("handle_taken");
    expect(d.writeProfile).toHaveBeenCalledWith("u1", expect.objectContaining({ username: "jona4827", tagline: "Hi" }), "verified");
  });

  it("never overwrites an existing member", async () => {
    const d = deps({ readAccount: async () => ({ handle: "old", createdAt: new Date(NOW - 86_400_000) }) });
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("skipped");
    expect(d.writeProfile).not.toHaveBeenCalled();
    expect(d.claimHandle).not.toHaveBeenCalled();
  });
});

describe("applyTourDraftToUser for members without identity verification", () => {
  const unverified = (over: Partial<Awaited<ReturnType<DraftApplyDeps["readAccount"]>>> = {}) =>
    async () => ({ handle: null, createdAt: new Date(NOW - 60_000), rootAllowed: false, aliasHandle: "jona4827", aliasPublished: false, ...over });

  it("puts the tour choices on the private /u/ alias, never on a root handle", async () => {
    const d = deps({ readAccount: unverified(), checkAlias: vi.fn(async (_u, h) => ({ ok: true, handle: h })) });
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("applied");
    expect(d.claimHandle).not.toHaveBeenCalled();
    expect(d.writeProfile).toHaveBeenCalledWith("u1", expect.objectContaining({ username: "jona.test", displayName: "Jona", tagline: "Hi" }), "alias");
  });

  it("keeps the automatic alias and still saves the choices when the wanted name is taken", async () => {
    const d = deps({ readAccount: unverified(), checkAlias: vi.fn(async () => ({ ok: false })) });
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("handle_taken");
    expect(d.writeProfile).toHaveBeenCalledWith("u1", expect.objectContaining({ username: "jona4827", tagline: "Hi" }), "alias");
  });

  it("leaves a member who already published an alias page untouched", async () => {
    const d = deps({ readAccount: unverified({ createdAt: new Date(NOW - 86_400_000), aliasPublished: true }), checkAlias: vi.fn(async () => ({ ok: true })) });
    expect(await applyTourDraftToUser("u1", draft, d)).toBe("skipped");
    expect(d.writeProfile).not.toHaveBeenCalled();
  });

  it("applies a draft found only by e-mail to a brand-new account only", async () => {
    const old = deps({ readAccount: unverified({ createdAt: new Date(NOW - 86_400_000) }), checkAlias: vi.fn(async () => ({ ok: true })) });
    expect(await applyTourDraftToUser("u1", draft, old, { recentOnly: true })).toBe("skipped");
    expect(old.writeProfile).not.toHaveBeenCalled();
    const fresh = deps({ readAccount: unverified(), checkAlias: vi.fn(async (_u, h) => ({ ok: true, handle: h })) });
    expect(await applyTourDraftToUser("u1", draft, fresh, { recentOnly: true })).toBe("applied");
  });
});
