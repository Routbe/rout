// @vitest-environment node
/**
 * Mastodon dynamic registration abuse boundary: a first-time instance
 * needs a verified proof-of-work plus fail-closed caps before ROUT POSTs
 * /api/v1/apps to it; a cached registration stays free. No network: the
 * pinned egress transport (node:https) and DNS validation are faked.
 */
import { EventEmitter } from "node:events";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  request: vi.fn(),
  calls: [] as { url: URL }[],
  rateOk: true,
  stored: null as { client_id: string; client_secret: string } | null,
}));

vi.mock("@/lib/safe-fetch.server", () => ({
  resolvePublicHost: vi.fn(async () => [{ address: "93.184.216.34", family: 4 }]),
}));
vi.mock("node:https", () => ({ default: { request: mocks.request } }));
vi.mock("@/shared/platform/neon", () => ({
  runSystemQuery: vi.fn(async (query: string) => {
    if (query.includes("rout_mastodon_app_get")) return mocks.stored ? [mocks.stored] : [];
    return [];
  }),
  sql: vi.fn(async () => []),
}));
vi.mock("@/shared/platform/rate-limit-db.server", () => ({
  hitRateLimit: vi.fn(async () => ({ ok: mocks.rateOk, retryAfter: 60 })),
}));

import { buildMastodonAuthorizeUrl } from "./mastodon-auth.server";

beforeEach(() => {
  mocks.calls = [];
  mocks.rateOk = true;
  mocks.stored = null;
  process.env["MASTODON_STATE_SECRET"] = "test-secret-for-registration-boundary";
  mocks.request.mockReset();
  mocks.request.mockImplementation(
    (url: URL, _options: Record<string, unknown>, cb: (res: unknown) => void) => {
      mocks.calls.push({ url });
      const req = new EventEmitter() as EventEmitter & {
        end: () => void;
        write: () => void;
        destroy: () => void;
      };
      req.write = () => undefined;
      req.destroy = vi.fn();
      req.end = () =>
        cb({
          statusCode: 200,
          statusMessage: "",
          headers: { "content-type": "application/json" },
          destroy: vi.fn(),
          async *[Symbol.asyncIterator]() {
            yield new TextEncoder().encode(
              JSON.stringify({ client_id: "cid", client_secret: "csecret" }),
            );
          },
        });
      return req;
    },
  );
});

describe("mastodon registration boundary", () => {
  it("refuses a first-time instance without proof-of-work, without any outbound POST", async () => {
    await expect(
      buildMastodonAuthorizeUrl({ instance: "new-one.example", origin: "https://rout.be" }),
    ).rejects.toMatchObject({ code: "registration_proof_required" });
    await expect(
      buildMastodonAuthorizeUrl({
        instance: "new-two.example",
        origin: "https://rout.be",
        authorizeRegistration: async () => false,
      }),
    ).rejects.toMatchObject({ code: "registration_proof_required" });
    expect(mocks.calls).toHaveLength(0);
  });

  it("refuses when the fail-closed registration cap is hit, even with proof", async () => {
    mocks.rateOk = false;
    await expect(
      buildMastodonAuthorizeUrl({
        instance: "capped.example",
        origin: "https://rout.be",
        authorizeRegistration: async () => true,
      }),
    ).rejects.toMatchObject({ code: "registration_rate_limited" });
    expect(mocks.calls).toHaveLength(0);
  });

  it("registers once with proof, then serves repeats from cache for free", async () => {
    let proofs = 0;
    const authorizeRegistration = async () => {
      proofs++;
      return true;
    };
    const first = await buildMastodonAuthorizeUrl({
      instance: "fresh.example",
      origin: "https://rout.be",
      authorizeRegistration,
    });
    expect(first.url).toContain("https://fresh.example/oauth/authorize");
    expect(mocks.calls).toHaveLength(1);
    expect(mocks.calls[0]!.url.pathname).toBe("/api/v1/apps");

    const second = await buildMastodonAuthorizeUrl({
      instance: "fresh.example",
      origin: "https://rout.be",
    });
    expect(second.url).toContain("https://fresh.example/oauth/authorize");
    expect(mocks.calls).toHaveLength(1); // no second registration POST
    expect(proofs).toBe(1); // cache hit spends no proof
  });

  it("a stored registration needs no proof and no POST", async () => {
    mocks.stored = { client_id: "stored-id", client_secret: "stored-secret" };
    const res = await buildMastodonAuthorizeUrl({
      instance: "known.example",
      origin: "https://rout.be",
    });
    expect(res.url).toContain("client_id=stored-id");
    expect(mocks.calls).toHaveLength(0);
  });
});
