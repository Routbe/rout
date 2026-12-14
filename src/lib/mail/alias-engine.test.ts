import { describe, expect, it } from "vitest";
import {
  acceptsMail, applySyncPlan, cacheFresh, canIssueHandle, planAliasSync,
  recordBounce, reverseTokenValid, transition, POLICY_CACHE_TTL_MS,
  type AliasRecord, type BreakerState,
} from "./alias-engine";

const base: AliasRecord = {
  handle: "jona", ownerId: "u1", forward: "jona@example.org",
  forwardConfirmed: true, state: "active", revocationEpoch: 3, badSince: null,
};

describe("alias lifecycle (formal/mail-6a invariants)", () => {
  it("pause raises epoch and starts the 60s clock; revoke does not restart it", () => {
    const paused = transition(base, { type: "pause" }, 1_000);
    expect(paused.revocationEpoch).toBe(4);
    expect(paused.badSince).toBe(1_000);
    expect(acceptsMail(paused)).toBe(false);
    const revoked = transition(paused, { type: "revoke" }, 5_000);
    expect(revoked.badSince).toBe(1_000);
    expect(revoked.revocationEpoch).toBe(5);
  });
  it("old-epoch reverse tokens die; current epoch on active alias lives", () => {
    expect(reverseTokenValid(base, 3)).toBe(true);
    const paused = transition(base, { type: "pause" }, 0);
    expect(reverseTokenValid(paused, 3)).toBe(false);
    const resumed = transition(paused, { type: "resume" }, 10);
    expect(reverseTokenValid(resumed, 3)).toBe(false);
    expect(reverseTokenValid(resumed, 4)).toBe(true);
  });
  it("tombstoned handles are never reissued", () => {
    const revoked = transition(base, { type: "revoke" }, 0);
    const tomb = transition(revoked, { type: "tombstone" }, 1);
    expect(canIssueHandle("jona", [tomb])).toBe(false);
    expect(canIssueHandle("other", [tomb])).toBe(true);
    expect(() => transition(tomb, { type: "resume" }, 2)).toThrow();
  });
  it("unconfirmed forward can never become active", () => {
    const pending = { ...base, state: "pending" as const, forwardConfirmed: false };
    expect(() => transition(pending, { type: "confirm" }, 0)).toThrow();
    expect(acceptsMail({ ...base, forwardConfirmed: false })).toBe(false);
  });
  it("cache is authoritative only within the TTL bound", () => {
    const entry = { record: base, loadedAt: 10_000 };
    expect(cacheFresh(entry, 10_000 + POLICY_CACHE_TTL_MS)).toBe(true);
    expect(cacheFresh(entry, 10_000 + POLICY_CACHE_TTL_MS + 1)).toBe(false);
    expect(cacheFresh(entry, 9_999)).toBe(false);
  });
  it("breaker: unverified bounces count for nothing, system never pauses", () => {
    let alias: BreakerState = { stream: "alias", verifiedBounces: 0, level: "closed" };
    for (let i = 0; i < 100; i++) alias = recordBounce(alias, false);
    expect(alias.level).toBe("closed");
    for (let i = 0; i < 20; i++) alias = recordBounce(alias, true);
    expect(alias.level).toBe("throttled");
    for (let i = 0; i < 30; i++) alias = recordBounce(alias, true);
    expect(alias.level).toBe("paused");
    let system: BreakerState = { stream: "system", verifiedBounces: 0, level: "closed" };
    for (let i = 0; i < 500; i++) system = recordBounce(system, true);
    expect(system.level).toBe("closed");
  });
});

describe("stalwart sync plan", () => {
  const desired = [
    { handle: "a", ownerId: "u1", forward: "a@example.org", state: "active" as const },
    { handle: "b", ownerId: "u2", forward: "b@example.org", state: "paused" as const },
  ];
  it("creates, updates, deletes and is idempotent", () => {
    const actual = [
      { handle: "a", ownerId: "u1", forward: "old@example.org", state: "active" as const },
      { handle: "gone", ownerId: "u9", forward: "g@example.org", state: "active" as const },
    ];
    const plan = planAliasSync(desired, actual);
    expect(plan.map((p) => p.type).sort()).toEqual(["create", "delete", "update"]);
    const after = applySyncPlan(actual, plan);
    expect(planAliasSync(desired, after)).toEqual([]);
  });
  it("another owner's alias is a conflict, never an overwrite", () => {
    const actual = [{ handle: "a", ownerId: "someone-else", forward: "x@example.org", state: "active" as const }];
    const plan = planAliasSync([desired[0]!], actual);
    expect(plan).toEqual([{ type: "conflict", handle: "a", reason: "owned by another member" }]);
    expect(applySyncPlan(actual, plan)).toEqual(actual);
  });
});
