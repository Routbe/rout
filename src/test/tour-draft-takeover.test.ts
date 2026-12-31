// @vitest-environment node
/**
 * Taking over tour choices after sign-in, end to end through /auth/continue with a
 * simulated signed-in session and an in-memory draft store behind the real
 * rout_onboarding_draft_* calls. Guards: binding to one sign-in link and one e-mail,
 * single use, the 30-minute window for links opened in another browser, and no
 * draft by e-mail alone.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const store = new Map<string, unknown>();
vi.mock("@/shared/platform/neon", () => ({
  sql: async (strings: TemplateStringsArray, ...values: unknown[]) => {
    const q = strings.join("?");
    const key = String(values[0]);
    if (q.includes("rout_onboarding_draft_put")) { store.set(key, JSON.parse(String(values[1]))); return []; }
    if (q.includes("rout_onboarding_draft_get")) return [{ draft: store.get(key) ?? null }];
    if (q.includes("rout_onboarding_draft_drop")) { store.delete(key); return []; }
    throw new Error(`unexpected sql: ${q}`);
  },
}));

type User = { id: string; email: string; createdAt: Date };
let session: User | null = null;
vi.mock("@/lib/auth/session.server", () => ({ currentUser: async () => session }));
vi.mock("@/shared/lib/app-mode", () => ({ appMode: () => "all", isAdminMode: () => false }));

const writes: { userId: string; displayName: unknown }[] = [];
const NOW = Date.UTC(2026, 10, 22, 21, 0, 0);
vi.mock("@/lib/tour-draft-apply.server", async (orig) => {
  const actual = await orig<typeof import("@/lib/tour-draft-apply.server")>();
  return {
    ...actual,
    applyTourDraftToUser: (userId: string, draft: never, _deps: unknown, opts: { recentOnly?: boolean }) =>
      actual.applyTourDraftToUser(userId, draft, {
        now: () => NOW,
        readAccount: async () => ({
          handle: null,
          createdAt: session?.createdAt ?? null,
          rootAllowed: false,
          aliasHandle: "member2026",
          aliasPublished: false,
        }),
        claimHandle: async () => ({ ok: false }),
        checkAlias: async (_u, h) => ({ ok: true, handle: h }),
        writeProfile: async (uid, input) => { writes.push({ userId: uid, displayName: input["displayName"] }); },
      }, opts),
  };
});

const draft = (name: string) => ({ handle: "mijnnaam42", displayName: name, bio: "", avatarUrl: "", socials: {}, preset: "noir", step: 4 });
const minutesAgo = (m: number) => new Date(NOW - m * 60_000);

async function continueWith(opts: { nonce?: string; cookie?: string }) {
  const { handlePostAuth } = await import("@/routes/auth_.continue");
  const url = new URL("https://rout.be/auth/continue");
  if (opts.nonce) url.searchParams.set("tl", opts.nonce);
  const headers: Record<string, string> = {};
  if (opts.cookie) headers["cookie"] = `rout_tour_draft=${opts.cookie}`;
  return handlePostAuth(new Request(url, { headers }));
}

async function planForLink(email: string, name: string) {
  const { upsertTourDraftForLink } = await import("@/lib/tour-draft.server");
  const { newTourLinkNonce } = await import("@/lib/tour-draft-link");
  const nonce = newTourLinkNonce();
  await upsertTourDraftForLink(email, nonce, draft(name) as never);
  return nonce;
}

describe("tour choices taken over after sign-in", () => {
  beforeEach(() => { store.clear(); writes.length = 0; session = null; });

  it("applies the draft from the sign-in link to a fresh account and lands on the Studio", async () => {
    const nonce = await planForLink("new@example.com", "Nieuw");
    session = { id: "u-new", email: "new@example.com", createdAt: minutesAgo(5) };
    const res = await continueWith({ nonce });
    expect(res.headers.get("location")).toBe("/studio");
    expect(writes).toEqual([{ userId: "u-new", displayName: "Nieuw" }]);
  });

  it("refuses a link draft for an account older than 30 minutes", async () => {
    const nonce = await planForLink("old@example.com", "Oud");
    session = { id: "u-old", email: "old@example.com", createdAt: minutesAgo(31) };
    await continueWith({ nonce });
    expect(writes).toEqual([]);
  });

  it("a replayed link applies nothing the second time", async () => {
    const nonce = await planForLink("new@example.com", "Nieuw");
    session = { id: "u-new", email: "new@example.com", createdAt: minutesAgo(5) };
    await continueWith({ nonce });
    await continueWith({ nonce });
    expect(writes).toHaveLength(1);
    expect(store.size).toBe(0);
  });

  it("a link meant for one e-mail never fills another account", async () => {
    const nonce = await planForLink("victim@example.com", "Aanvaller");
    session = { id: "u-other", email: "other@example.com", createdAt: minutesAgo(1) };
    await continueWith({ nonce });
    expect(writes).toEqual([]);
  });

  it("a draft stored under the bare e-mail address is never applied at sign-in", async () => {
    const { upsertTourDraft } = await import("@/lib/tour-draft.server");
    await upsertTourDraft("victim@example.com", draft("Geplant") as never);
    session = { id: "u-victim", email: "victim@example.com", createdAt: minutesAgo(1) };
    await continueWith({});
    expect(writes).toEqual([]);
  });

  it("a guessed nonce finds nothing", async () => {
    await planForLink("victim@example.com", "Echt");
    session = { id: "u-victim", email: "victim@example.com", createdAt: minutesAgo(1) };
    await continueWith({ nonce: "0".repeat(64) });
    expect(writes).toEqual([]);
  });

  it("the browser's own cookie draft is used once and then gone", async () => {
    const { upsertTourDraftByToken } = await import("@/lib/tour-draft.server");
    const token = "a".repeat(64);
    await upsertTourDraftByToken(token, draft("Eigen") as never);
    session = { id: "u-own", email: "own@example.com", createdAt: minutesAgo(2) };
    await continueWith({ cookie: token });
    await continueWith({ cookie: token });
    expect(writes).toEqual([{ userId: "u-own", displayName: "Eigen" }]);
  });
});

describe("sign-in link nonce", () => {
  it("is added to the callback URL and nothing else changes", async () => {
    const { withTourLinkNonce } = await import("@/lib/tour-draft-link");
    const out = new URL(withTourLinkNonce("https://rout.be/api/auth/magic-link/verify?token=abc&callbackURL=%2Fauth%2Fcontinue", "f".repeat(64)));
    expect(out.searchParams.get("token")).toBe("abc");
    expect(out.searchParams.get("callbackURL")).toBe(`/auth/continue?tl=${"f".repeat(64)}`);
  });
});
