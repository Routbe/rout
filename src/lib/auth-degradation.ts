/**
 * ADR-13 deterministic auth-degradation contract.
 *
 * One shape, two producers: the app (this module, when the process is up
 * but the agent-owned state file says non-ONLINE) and the Caddy edge
 * (`handle_errors` in infra/single-sovereign/Caddyfile, when no upstream
 * can answer at all). The JSON keys, the closed error_code enum and the
 * standalone maintenance page are contract-tested against each other
 * (src/lib/auth-degradation.test.ts and
 * infra/single-sovereign/ci/fault-injection.py).
 *
 * The state machine itself is owned by the pull/slot agent
 * (infra/single-sovereign/scripts/rout-slot.py); the app never invents
 * its own state. Without ROUT_DEGRADATION_STATE_FILE the app is ONLINE,
 * which keeps every current deployment byte-identical in behaviour.
 */

export const DEGRADATION_STATES = [
  "ONLINE",
  "DRAINING",
  "DEGRADED_READONLY",
  "MAINTENANCE",
] as const;
export type DegradationState = (typeof DEGRADATION_STATES)[number];

export const DEGRADATION_ERROR_CODES = [
  "auth_draining",
  "auth_maintenance",
  "auth_degraded_readonly",
  "upstream_unavailable",
] as const;
export type DegradationErrorCode = (typeof DEGRADATION_ERROR_CODES)[number];

export interface DegradationSnapshot {
  state: DegradationState;
  /** RFC3339 instant the drain/maintenance is expected to end, or null. */
  drainDeadline: string | null;
  reason: string | null;
}

export const ONLINE_SNAPSHOT: DegradationSnapshot = {
  state: "ONLINE",
  drainDeadline: null,
  reason: null,
};

/** Bounded default when no deadline is known; never presented as fact. */
export const DEFAULT_RETRY_AFTER_SECONDS = 30;
export const MAX_RETRY_AFTER_SECONDS = 3600;

const ERROR_CODE_BY_STATE: Record<Exclude<DegradationState, "ONLINE">, DegradationErrorCode> = {
  DRAINING: "auth_draining",
  DEGRADED_READONLY: "auth_degraded_readonly",
  MAINTENANCE: "auth_maintenance",
};

/**
 * Parse the agent-written state file. Anything malformed is MAINTENANCE,
 * never ONLINE: a configured-but-broken state file must fail closed, not
 * silently re-open auth during a drain. The agent writes atomically
 * (tmp + rename), so a torn read is not an expected path.
 */
export function parseDegradationState(text: string): DegradationSnapshot {
  try {
    const raw = JSON.parse(text) as Record<string, unknown>;
    const state = raw["state"];
    if (typeof state !== "string" || !(DEGRADATION_STATES as readonly string[]).includes(state)) {
      return { state: "MAINTENANCE", drainDeadline: null, reason: "state_file_invalid" };
    }
    const deadline = raw["drain_deadline"];
    const drainDeadline =
      typeof deadline === "string" && !Number.isNaN(Date.parse(deadline)) ? deadline : null;
    const reason = typeof raw["reason"] === "string" ? raw["reason"].slice(0, 200) : null;
    return { state: state as DegradationState, drainDeadline, reason };
  } catch {
    return { state: "MAINTENANCE", drainDeadline: null, reason: "state_file_unparseable" };
  }
}

export function retryAfterSeconds(snapshot: DegradationSnapshot, nowMs: number): number {
  if (snapshot.drainDeadline) {
    const seconds = Math.ceil((Date.parse(snapshot.drainDeadline) - nowMs) / 1000);
    if (seconds > 0) return Math.min(seconds, MAX_RETRY_AFTER_SECONDS);
  }
  return DEFAULT_RETRY_AFTER_SECONDS;
}

export interface DegradationBody {
  state: DegradationState;
  error_code: DegradationErrorCode;
  drain_deadline: string | null;
  retry_after_seconds: number;
  retryable: boolean;
}

export function degradationBody(snapshot: DegradationSnapshot, nowMs: number): DegradationBody {
  const state = snapshot.state === "ONLINE" ? "MAINTENANCE" : snapshot.state;
  return {
    state,
    error_code: ERROR_CODE_BY_STATE[state],
    drain_deadline: snapshot.drainDeadline,
    retry_after_seconds: retryAfterSeconds(snapshot, nowMs),
    // Draining/degraded work again after the deadline; maintenance is
    // retryable too but without a promised instant, so clients must
    // back off instead of hammering. Nothing here is a hard refusal.
    retryable: true,
  };
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
/** Liveness/readiness must keep answering or the agent cannot gate. */
const EXEMPT_PATHS = new Set(["/api/healthz", "/api/readyz"]);

export type DegradationDecision =
  { kind: "pass" } | { kind: "json"; status: 503 } | { kind: "maintenance-page"; status: 503 };

/**
 * What a request gets in a non-ONLINE state:
 * - ONLINE: everything passes.
 * - DRAINING: auth/API mutations are refused with the JSON contract
 *   (this is what stops new OTP mail during a drain; an OTP issued
 *   before the drain keeps its original expiry and is never extended),
 *   reads and pages keep being served by the draining slot.
 * - DEGRADED_READONLY: same refusal for mutations, reads pass.
 * - MAINTENANCE: API gets JSON, page routes get the standalone 503.
 */
export function degradationDecision(
  snapshot: DegradationSnapshot,
  method: string,
  pathname: string,
): DegradationDecision {
  if (snapshot.state === "ONLINE") return { kind: "pass" };
  if (EXEMPT_PATHS.has(pathname)) return { kind: "pass" };
  const isApi = pathname === "/api" || pathname.startsWith("/api/");
  if (snapshot.state === "MAINTENANCE") {
    return isApi ? { kind: "json", status: 503 } : { kind: "maintenance-page", status: 503 };
  }
  // DRAINING / DEGRADED_READONLY
  if (isApi && !SAFE_METHODS.has(method.toUpperCase())) {
    return { kind: "json", status: 503 };
  }
  return { kind: "pass" };
}

export function degradationJsonResponse(snapshot: DegradationSnapshot, nowMs: number): Response {
  const body = degradationBody(snapshot, nowMs);
  return new Response(JSON.stringify(body), {
    status: 503,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "retry-after": String(body.retry_after_seconds),
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}

/**
 * Fully standalone maintenance page: inline SVG/CSS only, zero external
 * calls, no credential form (no fake offline login). The edge serves a
 * byte-equivalent page from the Caddyfile; keep the markers
 * `rout-maintenance` and the header set in sync (contract test).
 */
export function maintenancePageHtml(retryAfter: number): string {
  return [
    "<!doctype html>",
    '<html lang="nl"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>ROUT — tijdelijk onderhoud</title>",
    "<style>body{font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#101418;color:#e8ecef}main{max-width:32rem;padding:2rem;text-align:center}svg{width:3rem;height:3rem}</style>",
    "</head><body><main data-rout-maintenance>",
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>',
    "<h1>Tijdelijk onderhoud</h1>",
    "<p>ROUT is even niet bereikbaar. Er is niets verloren: probeer het zo opnieuw. Inloggen kan pas weer zodra de dienst terug is.</p>",
    `<p>Probeer opnieuw over ongeveer ${retryAfter} seconden.</p>`,
    "</main></body></html>",
  ].join("\n");
}

export function maintenancePageResponse(snapshot: DegradationSnapshot, nowMs: number): Response {
  const retryAfter = retryAfterSeconds(snapshot, nowMs);
  return new Response(maintenancePageHtml(retryAfter), {
    status: 503,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "retry-after": String(retryAfter),
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}
