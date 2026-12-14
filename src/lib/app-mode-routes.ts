/**
 * Build-time hard split (used by vite.config.ts, no runtime imports).
 * Returns a regex for the router generator's `routeFileIgnorePattern`: matching
 * route files are left out of the route tree, so their pages and everything they
 * import never enter the bundle. Tested against single file/folder names.
 */
export type BuildMode = "public" | "admin" | "all";

export function buildMode(env: Record<string, string | undefined>): BuildMode {
  const v = env["VITE_APP_MODE"] || env["APP_MODE"];
  return v === "public" || v === "admin" ? v : "all";
}

/** Admin pages + raw admin API. */
const ADMIN = String.raw`^(admin(?:\..+)?|api_?\.admin(?:\..+)?)$`;

/** In admin mode keep only: shell, session gate, admin pages, sign-in and the few public endpoints it needs.
 * Cron routes are deliberately NOT kept: scheduled work runs on the public
 * deployment only, and the admin project has its crons disabled as well.
 * The proof-of-work challenge + worker and the CSP report endpoint stay,
 * because the admin sign-in and the browser-hardening headers need them. */
const ADMIN_KEEP = String.raw`^(?!(?:__root\.tsx$|_authenticated(?:\.tsx)?$|admin(?:\.|$)|auth(?:\.tsx|\.index\.tsx|\.\$authView\.tsx|_\.continue\.ts)$|api_\.auth\.|api_\.public\.(?:auth\.providers|session\.logout|health|reports|avatar|proxy-image)\.ts$|api_\.v1\.pow\.challenge\.ts$|workers\.rout-pow\[\.\]js\.ts$|api_\.healthz\.ts$)).+`;

export function routeIgnorePattern(mode: BuildMode): string | undefined {
  if (mode === "public") return ADMIN;
  if (mode === "admin") return ADMIN_KEEP;
  return undefined;
}
