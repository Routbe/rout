/**
 * Split-brain deployment mode (client-safe).
 *
 *   public — rout.be: every /admin surface is a hard 404, and the admin
 *            routes are excluded from the build (src/lib/app-mode-routes.ts).
 *   admin  — rout.dlp.li only: every other host is a hard 421, only the
 *            admin portal + its sign-in are served, cron endpoints are a
 *            hard 404, no social login, and every response is noindex.
 *   all    — unset (local dev / single deploy): everything served, as before.
 *            A Vercel production build refuses this mode
 *            (scripts/check-release-env.ts): isolation must be explicit.
 *
 * Set via VITE_APP_MODE (build time, both bundles); the server also honours APP_MODE.
 */
export type AppMode = "public" | "admin" | "all";

const parse = (v: unknown): AppMode | null => (v === "public" || v === "admin" ? v : null);

export function appMode(): AppMode {
  const built = parse(import.meta.env["VITE_APP_MODE"]);
  // A server override cannot reopen routes removed from a pinned client build.
  if (built) return built;
  const server = typeof process !== "undefined" ? parse(process.env?.["APP_MODE"]) : null;
  return server ?? "all";
}

export const isAdminMode = () => appMode() === "admin";
export const isPublicMode = () => appMode() === "public";

/** Admin-only surfaces (pages + raw API). */
export function isAdminPath(pathname: string): boolean {
  return /^\/(admin|api_?\/admin)(\/|$)/.test(pathname);
}

/** Paths the admin portal may serve; everything else redirects to the admin sign-in. */
export function isAdminPortalPath(pathname: string): boolean {
  return (
    isAdminPath(pathname) ||
    /^\/auth(?:\/(?:sign-in|continue|reset-password))?\/?$/.test(pathname) ||
    /^\/api_?\/auth(?:\/|$)/.test(pathname) ||
    /^\/(?:_serverFn|assets|@(vite|fs|id|react-refresh)|src|node_modules|__)(?:\/|$)/.test(pathname) ||
    /^\/api\/public\/(?:auth\/providers|session\/logout|health|reports|avatar|proxy-image)(?:\/|$)/.test(pathname) ||
    /^\/api\/v1\/pow\/challenge\/?$/.test(pathname) ||
    /^\/workers\/rout-pow\.js$/.test(pathname) ||
    /^\/api\/healthz\/?$/.test(pathname) ||
    /^\/(?:favicon\.(?:ico|png|svg)|apple-touch-icon\.png|icon-\d+\.png|manifest\.json|robots\.txt)$/.test(pathname)
  );
}

export type ModeDecision = { kind: "allow" } | { kind: "notFound" } | { kind: "redirect"; to: string };

/** Cron endpoints: public-build only, never on the admin deployment. */
export function isCronPath(pathname: string): boolean {
  return /^\/api(?:_)?\/public\/cron(?:\/|$)/.test(pathname);
}

/**
 * Single routing decision used by the server edge (src/server.ts) and the
 * router (__root beforeLoad). Cron on admin is a hard 404, never a redirect:
 * a scheduler must see a refusal, not a sign-in page it could follow.
 */
export function modeDecision(mode: AppMode, pathname: string): ModeDecision {
  if (mode === "public" && isAdminPath(pathname)) return { kind: "notFound" };
  if (mode === "admin" && isCronPath(pathname)) return { kind: "notFound" };
  if (mode === "admin" && !isAdminPortalPath(pathname)) {
    return { kind: "redirect", to: "/auth/sign-in?redirect=%2Fadmin" };
  }
  return { kind: "allow" };
}

/**
 * Server-edge variant: only GET/HEAD page requests may redirect to the
 * sign-in; a mutating or API request outside the portal is a hard 404.
 */
export function serverModeDecision(mode: AppMode, method: string, pathname: string): ModeDecision {
  const decision = modeDecision(mode, pathname);
  if (decision.kind === "redirect" && method !== "GET" && method !== "HEAD") {
    return { kind: "notFound" };
  }
  return decision;
}

/** The one host an admin build may answer on. */
export const ADMIN_HOST = "rout.dlp.li";

/** X-Robots-Tag value stamped on every admin-build response. */
export const ADMIN_ROBOTS_TAG = "noindex, nofollow, noarchive";

/**
 * Host allowlist for a pinned build. The host comes from the request URL
 * only: x-forwarded-host is caller-controlled metadata and must never widen
 * this. Exact match after lower-casing and port stripping — no trailing
 * dot, no subdomain, no *.vercel.app deployment host.
 * - admin build: only rout.dlp.li;
 * - public build: never rout.dlp.li (a public bundle must not squat the
 *   admin origin, even with its admin routes excluded);
 * - all (dev): unrestricted.
 */
export function hostAllowed(mode: AppMode, urlHost: string): boolean {
  const host = urlHost.toLowerCase().replace(/:\d+$/, "");
  if (mode === "admin") return host === ADMIN_HOST;
  if (mode === "public") return host !== ADMIN_HOST;
  return true;
}

/** Social/OAuth sign-in is never allowed on the admin portal. */
export function socialLoginAllowed(mode: AppMode): boolean {
  return mode !== "admin";
}

/* ---------- Client shell mode (UI only — never a security decision) ---------- */

export type ShellMode = "public" | "admin";
export const MODE_OVERRIDE_KEY = "app:mode-override";
const shell = (v: unknown): ShellMode | null => (v === "public" || v === "admin" ? v : null);

/** Fixed when the build pins VITE_APP_MODE; overrides are then ignored and the switcher hidden. */
export const isModeFixed = () => shell(import.meta.env["VITE_APP_MODE"]) !== null;

/**
 * Which shell the browser should show. Priority: build env → hostname (admin.*, rout.dlp.li)
 * → ?mode= → localStorage override → "public". Call only after hydration (reads window).
 * Server-side access rules still come from appMode() + assertAdminRole.
 */
export function detectShellMode(): ShellMode {
  const fixed = shell(import.meta.env["VITE_APP_MODE"]);
  if (fixed) return fixed;
  if (typeof window === "undefined") return "public";
  const host = window.location.hostname;
  if (host.startsWith("admin.") || host === "rout.dlp.li") return "admin";
  const param = shell(new URLSearchParams(window.location.search).get("mode"));
  if (param) return param;
  try {
    const stored = shell(window.localStorage.getItem(MODE_OVERRIDE_KEY));
    if (stored) return stored;
  } catch {
    /* storage blocked */
  }
  return "public";
}

/** Dev/preview only: never on a pinned production build. */
export function canSwitchShellMode(): boolean {
  if (isModeFixed() || typeof window === "undefined") return false;
  if (import.meta.env.DEV) return true;
  const h = window.location.hostname;
  return h === "localhost";
}
