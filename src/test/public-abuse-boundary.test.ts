// @vitest-environment node
/**
 * Regression guard for the 2026-12-13 six-path audit (G1–G11): every
 * user-influenced outbound fetch goes through the central pinned egress
 * guard, and every public credit/message/payment path carries its
 * proof-of-work and/or fail-closed cap. Behavioural proof lives in
 * ssrf-guard.test.ts, cimd.test.ts, mastodon-registration.test.ts and
 * mastodon-registration-0329.test.ts; this file pins the wiring so a
 * future refactor cannot silently drop a boundary.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";

const ROOT = join(__dirname, "..", "..");
const read = (path: string) => readFileSync(join(ROOT, path), "utf8");

describe("G1–G4: user-host fetches use the pinned egress guard", () => {
  const pinnedCallers = [
    "src/lib/webhooks/webhooks.server.ts",
    "src/lib/agent/chronos.server.ts",
    "src/lib/bluesky-auth.server.ts",
    "src/lib/mastodon-auth.server.ts",
    "src/lib/tip-social.server.ts",
    "src/lib/public-image.server.ts",
    "src/lib/fediverse-profile.server.ts",
    "src/lib/integrations/mastodon.server.ts",
    "src/lib/identity/proofs/relme.server.ts",
    "src/lib/identity/proofs/mastodon.server.ts",
    "src/lib/atproto-verify.server.ts",
    "src/lib/broadcast.server.ts",
    "src/lib/auth/email-sync-webhook.server.ts",
    "src/lib/booking-engine/adapters/fetchers.server.ts",
    "src/lib/org-attestation/dns-verifier.server.ts",
    "src/lib/subdomain.functions.ts",
    "src/routes/api_.public.brand-logo.ts",
    "src/routes/api_.public.identity.w-callback.ts",
    "src/lib/identity/identity.functions.ts",
  ];
  it.each(pinnedCallers)("%s fetches pinned", (path) => {
    expect(read(path)).toContain("pinnedOutboundFetch");
  });

  it("no validate-then-fetch remains on the audited paths", () => {
    for (const path of pinnedCallers) {
      const src = read(path);
      // A bare fetch( of a user URL is the rebinding hole; fixed-host
      // fetches (presigned storage) are the only allowed remainder.
      const bare = [...src.matchAll(/(?<![\w.])fetch\(/g)].length;
      const allowed = path === "src/lib/integrations/mastodon.server.ts" ? 1 : 0;
      expect(bare, `${path} bare fetch count`).toBeLessThanOrEqual(allowed);
    }
  });

  it("Bluesky start is rate-limited fail-closed before discovery", () => {
    const src = read("src/routes/api_.public.bluesky.start.ts");
    expect(src).toContain('"bluesky-start"');
    expect(src).toContain("failClosed: true");
  });
});

describe("G3: did:web cannot smuggle a private host", () => {
  it("refuses did:web:169.254.169.254 without any fetch", async () => {
    const fetchSpy = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", fetchSpy);
    try {
      const { startBlueskyLogin } = await import("@/lib/bluesky-auth.server");
      await expect(
        startBlueskyLogin({ handle: "did:web:169.254.169.254", origin: "https://rout.be" }),
      ).rejects.toThrow();
      await expect(
        startBlueskyLogin({ handle: "did:web:evil.example%40internal", origin: "https://rout.be" }),
      ).rejects.toThrow();
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("G5: Mastodon registration is never free", () => {
  it("route guards fail-closed and confirms first-time instances with PoW", () => {
    const src = read("src/routes/api_.public.mastodon.start.ts");
    expect(src.match(/failClosed: true/g)).toHaveLength(2);
    expect(src).toContain("mastodonRegistrationCached");
    expect(src).toContain("createAltchaChallenge");
    expect(src).toContain("verifyAltcha");
  });
  it("caps are per-instance and global, fail-closed", () => {
    const src = read("src/lib/mastodon-auth.server.ts");
    expect(src).toContain('"mastodon-register-instance"');
    expect(src).toContain('"mastodon-register-global"');
    expect(src).toContain("APP_CACHE_MAX");
  });
});

describe("G6–G11: credit, mailbox, booking and payment paths", () => {
  it("identity verification start has a per-user fail-closed cap", () => {
    const src = read("src/lib/identity/identity.functions.ts");
    expect(src).toContain('"identity-verify-start-hour"');
    expect(src).toContain('"identity-verify-start-day"');
    expect(src).toContain("failClosed: true");
  });

  it("magic-link has a fail-closed per-mailbox cap with a success-shaped refusal", () => {
    const src = read("src/routes/api_.auth.$.ts");
    expect(src).toContain('"magic-link-mailbox"');
    expect(src).toContain("failClosed: true");
    expect(src).toContain("json({ status: true }, 200)");
  });

  it("passkey signup limit is fail-closed", () => {
    expect(read("src/routes/api_.auth-passkey.signup.ts")).toContain("failClosed: true");
  });

  it("booking hold needs PoW and both booking limits fail closed", () => {
    const src = read("src/lib/booking-engine/booking.functions.ts");
    expect(src).toContain('"booking_hold_event"');
    expect(src.match(/failClosed: true/g)?.length).toBeGreaterThanOrEqual(3);
    expect(src).toContain("verifyAltcha");
  });

  it("gift-card checkout needs PoW and the payment-attempt caps", () => {
    const src = read("src/lib/gift-cards.functions.ts");
    expect(src).toContain("verifyAltcha");
    expect(src).toContain('assertPaymentAttemptAllowed(getRequest(), "gift-card")');
  });

  it("support limits fail closed in both variants", () => {
    expect(read("src/lib/support/support.functions.ts")).toContain("failClosed: true");
    expect(read("src/routes/api_.v1.support.checkout.ts")).toContain("failClosed: true");
  });

  it("questions proof is bound to the request", () => {
    expect(read("src/lib/questions.functions.ts")).toContain(
      'verifyAltcha(data.altcha ?? null, { request: getRequest(), action: "form" })',
    );
  });
});
