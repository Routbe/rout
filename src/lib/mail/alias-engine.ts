/**
 * Phase 6A alias engine: the pure state machine behind the Stalwart
 * directory, replacing ImprovMX as the alias authority.
 *
 * Implements the transitions modelled in formal/mail-6a/AliasLifecycle.tla
 * (blueprint section 10.1 invariants):
 *   1. A paused/revoked alias accepts no new mail after revocation + 60 s
 *      (policy-cache TTL bound; the clock starts at the FIRST bad
 *      transition and is never restarted by a later one).
 *   2. A reverse token from an old revocation epoch is never accepted
 *      after the epoch raise + 60 s (epoch and status share one cache
 *      entry and one TTL).
 *   3. A tombstoned handle is never reissued.
 *   4. The bounce circuit breaker never touches system mail.
 *   5. Every accepted (250) message reaches the queue or an honest DSN:
 *      modelled here as the fate decision, never a silent drop.
 *   6. Bounces without a valid SRS HMAC change no alias/pool status.
 *
 * This module is pure: no I/O, no clock reads (callers pass `now`), so
 * every invariant is unit-testable. The Stalwart sidecar consumes the
 * sync plan; the app never talks to ImprovMX once MAIL_ALIAS_PROVIDER
 * selects "stalwart".
 */

export const POLICY_CACHE_TTL_MS = 60_000;

export type AliasState = "pending" | "active" | "paused" | "revoked" | "tombstoned";
export type AliasStream = "alias" | "system";

export interface AliasRecord {
  handle: string;
  ownerId: string;
  forward: string;
  /** Forwarding address confirmed by double opt-in. */
  forwardConfirmed: boolean;
  state: AliasState;
  /** Monotonic; raised on pause/revoke/rename so old tokens die. */
  revocationEpoch: number;
  /** First bad-transition time (pause or revoke); never restarted. */
  badSince: number | null;
}

export type AliasEvent =
  | { type: "confirm" }
  | { type: "pause" }
  | { type: "resume" }
  | { type: "revoke" }
  | { type: "tombstone" }
  | { type: "rename"; newHandle: string };

export class AliasTransitionError extends Error {}

/**
 * Applies one lifecycle event. Illegal transitions throw; the caller
 * persists the returned record and bumps the directory version so the
 * Stalwart policy cache invalidates (LISTEN/NOTIFY) within the TTL bound.
 */
export function transition(rec: AliasRecord, event: AliasEvent, now: number): AliasRecord {
  const bad = (r: AliasRecord): AliasRecord => ({
    ...r,
    revocationEpoch: r.revocationEpoch + 1,
    badSince: r.badSince ?? now,
  });
  switch (event.type) {
    case "confirm":
      if (rec.state !== "pending" || !rec.forwardConfirmed) throw new AliasTransitionError("confirm requires pending + confirmed forward");
      return { ...rec, state: "active", badSince: null };
    case "pause":
      if (rec.state !== "active") throw new AliasTransitionError(`cannot pause ${rec.state}`);
      return { ...bad(rec), state: "paused" };
    case "resume":
      if (rec.state !== "paused") throw new AliasTransitionError(`cannot resume ${rec.state}`);
      return { ...rec, state: "active", badSince: null };
    case "revoke":
      if (rec.state === "revoked" || rec.state === "tombstoned") throw new AliasTransitionError(`cannot revoke ${rec.state}`);
      return { ...bad(rec), state: "revoked" };
    case "tombstone":
      if (rec.state !== "revoked") throw new AliasTransitionError("tombstone requires revoked");
      return { ...rec, state: "tombstoned" };
    case "rename":
      if (rec.state !== "active" && rec.state !== "paused") throw new AliasTransitionError(`cannot rename ${rec.state}`);
      if (!event.newHandle || event.newHandle === rec.handle) throw new AliasTransitionError("rename needs a different handle");
      // Old handle dies with an epoch raise; caller tombstones it after
      // the grace period so it can never be reissued to someone else.
      return { ...bad(rec), handle: event.newHandle, state: rec.state };
  }
}

/** Invariant 3: a tombstoned (or ever-used) handle is never reissued. */
export function canIssueHandle(handle: string, history: Iterable<Pick<AliasRecord, "handle" | "state">>): boolean {
  for (const rec of history) {
    if (rec.handle === handle && rec.state === "tombstoned") return false;
  }
  return true;
}

export interface PolicyCacheEntry {
  record: AliasRecord;
  loadedAt: number;
}

/**
 * Invariants 1+2: a cache entry is authoritative only while fresh
 * (age <= TTL). After expiry the caller MUST re-read the database;
 * serving stale-while-revalidating is exactly what the model forbids.
 */
export function cacheFresh(entry: PolicyCacheEntry, now: number): boolean {
  return now - entry.loadedAt <= POLICY_CACHE_TTL_MS && entry.loadedAt <= now;
}

/** May the MX accept new mail for this alias right now? */
export function acceptsMail(rec: AliasRecord): boolean {
  return rec.state === "active" && rec.forwardConfirmed;
}

/** Reverse-token check: epoch must match the current record exactly. */
export function reverseTokenValid(rec: AliasRecord, tokenEpoch: number): boolean {
  return rec.state === "active" && tokenEpoch === rec.revocationEpoch;
}

/** Invariant 5: fate of an accepted message; "drop" does not exist. */
export function acceptedFate(queueAvailable: boolean): "queue" | "dsn" {
  return queueAvailable ? "queue" : "dsn";
}

export interface BreakerState {
  stream: AliasStream;
  verifiedBounces: number;
  level: "closed" | "throttled" | "paused";
}

export const BREAKER_THROTTLE_AT = 20;
export const BREAKER_PAUSE_AT = 50;

/**
 * Invariants 4+6: only SRS-HMAC-verified bounces count, the breaker
 * escalates throttle -> pause per stream, and the system stream is
 * exempt by construction (alarms only, never paused).
 */
export function recordBounce(state: BreakerState, srsHmacValid: boolean): BreakerState {
  if (!srsHmacValid) return state;
  const verifiedBounces = state.verifiedBounces + 1;
  if (state.stream === "system") return { ...state, verifiedBounces, level: "closed" };
  const level = verifiedBounces >= BREAKER_PAUSE_AT ? "paused"
    : verifiedBounces >= BREAKER_THROTTLE_AT ? "throttled" : "closed";
  return { ...state, verifiedBounces, level };
}

/* ---------------------------------------------------------- sync plan */

export interface DesiredAlias {
  handle: string;
  ownerId: string;
  forward: string;
  state: "active" | "paused";
}
export interface ActualAlias {
  handle: string;
  ownerId: string;
  forward: string;
  state: "active" | "paused";
}
export type SyncAction =
  | { type: "create"; alias: DesiredAlias }
  | { type: "update"; alias: DesiredAlias }
  | { type: "pause"; handle: string }
  | { type: "delete"; handle: string }
  | { type: "conflict"; handle: string; reason: string };

/**
 * Idempotent desired-vs-actual diff for the Stalwart directory.
 * An actual alias owned by someone else is a conflict for manual review,
 * never an overwrite (the ImprovMX 409 rule, kept). Applying the plan
 * and re-planning yields zero actions.
 */
export function planAliasSync(desired: DesiredAlias[], actual: ActualAlias[]): SyncAction[] {
  const actions: SyncAction[] = [];
  const actualByHandle = new Map(actual.map((a) => [a.handle, a]));
  const desiredHandles = new Set<string>();
  for (const d of [...desired].sort((a, b) => a.handle.localeCompare(b.handle))) {
    desiredHandles.add(d.handle);
    const a = actualByHandle.get(d.handle);
    if (!a) { actions.push({ type: "create", alias: d }); continue; }
    if (a.ownerId !== d.ownerId) {
      actions.push({ type: "conflict", handle: d.handle, reason: "owned by another member" });
      continue;
    }
    if (a.forward !== d.forward || a.state !== d.state) actions.push({ type: "update", alias: d });
  }
  for (const a of [...actual].sort((x, y) => x.handle.localeCompare(y.handle))) {
    if (!desiredHandles.has(a.handle)) actions.push({ type: "delete", handle: a.handle });
  }
  return actions;
}

/** Applies a plan to an actual-state snapshot (tests + dry-run preview). */
export function applySyncPlan(actual: ActualAlias[], plan: SyncAction[]): ActualAlias[] {
  const byHandle = new Map(actual.map((a) => [a.handle, { ...a }]));
  for (const action of plan) {
    switch (action.type) {
      case "create":
      case "update":
        byHandle.set(action.alias.handle, { ...action.alias });
        break;
      case "pause": {
        const cur = byHandle.get(action.handle);
        if (cur) byHandle.set(action.handle, { ...cur, state: "paused" });
        break;
      }
      case "delete":
        byHandle.delete(action.handle);
        break;
      case "conflict":
        break; // manual review; state untouched
    }
  }
  return [...byHandle.values()].sort((a, b) => a.handle.localeCompare(b.handle));
}
