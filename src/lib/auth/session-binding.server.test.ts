// @vitest-environment node
/**
 * Adversarial regression: the first hard-drift write must record the
 * ORIGINAL anchor, never the attacker's current context. The definer
 * (db/0331) inserts the anchor it is handed when no binding row exists
 * yet, so handing it the current context would anchor the session to a
 * stolen cookie's first replay and let the second replay straight in.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  row: null as Record<string, unknown> | null,
  writes: [] as unknown[][],
}));

vi.mock("@/shared/platform/neon", () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => {
    const text = strings.join("?");
    if (text.includes("rout_session_binding_read")) return Promise.resolve([mocks.row]);
    if (text.includes("rout_session_binding_write")) {
      mocks.writes.push(values);
      return Promise.resolve([{ ok: true }]);
    }
    return Promise.resolve([]);
  },
}));
vi.mock("@/lib/better-auth.server", () => ({
  resolveAuthSecret: () => ({ secret: "test-secret-test-secret-test-secret" }),
}));
vi.mock("@/lib/audit-log.server", () => ({ recordSecurityEvent: vi.fn() }));
vi.mock("@/lib/request-context", () => ({ readRequestCookie: () => undefined }));
vi.mock("./step-up.server", () => ({ verifyStepUpCookie: async () => null }));
vi.mock("@/lib/site-mail.server", () => ({ later: vi.fn(), notifySessionDrift: vi.fn() }));

import { enforceSessionBinding } from "./session-binding.server";

const SESSION = {
  id: "00000000-0000-4000-8000-0000000000aa",
  ipAddress: "203.0.113.7",
  userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/130.0 Safari/537.36",
};
const ATTACKER = new Request("https://rout.be/dashboard", {
  headers: {
    "x-real-ip": "198.51.100.9",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Firefox/132.0",
  },
});

beforeEach(() => {
  process.env["ROUT_SESSION_HARDENING"] = "1";
  mocks.writes = [];
  mocks.row = {
    anchor_ip_hash: null,
    anchor_ua_family: null,
    drift_state: null,
    notified_at: null,
    absolute_expires_at: new Date(Date.now() + 86_400_000).toISOString(),
  };
});

describe("enforceSessionBinding anchor poisoning", () => {
  it("a first hard-drift replay cannot re-anchor the session to itself", async () => {
    expect(await enforceSessionBinding(SESSION, "user-1", ATTACKER)).toBe(false);
    expect(mocks.writes).toHaveLength(1);
    const [, anchorIpHash, anchorUaFamily, driftState, reanchor] = mocks.writes[0]!;
    // The recorded anchor is the creation context, not the attacker's.
    expect(anchorUaFamily).toBe("chrome/macos");
    expect(driftState).toBe("hard");
    expect(reanchor).toBe(false);

    // Second replay, now with the binding row the first write created:
    // still hard drift, still refused.
    mocks.row = {
      anchor_ip_hash: anchorIpHash,
      anchor_ua_family: anchorUaFamily,
      drift_state: driftState,
      notified_at: null,
      absolute_expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    };
    expect(await enforceSessionBinding(SESSION, "user-1", ATTACKER)).toBe(false);
  });
});
