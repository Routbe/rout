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

/**
 * Admin pages + raw admin API, plus the dev e-mail preview route: it
 * imports the admin test-mail sender, so a pinned public build must not
 * carry it (local dev / "all" mode keeps it).
 */
const ADMIN = String.raw`^(admin(?:\..+)?|api_?\.admin(?:\..+)?|dev\.emails\.tsx)$`;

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

/**
 * The admin shell is the one admin module the shared root route names
 * (lazily, behind a build-mode ternary). Constant-folding that ternary
 * is a bundler optimisation, not a guarantee: vite.config.ts resolves
 * this specifier to an empty shell stub in public builds, so the admin
 * shell and everything it imports physically cannot enter the public
 * bundle. The bundle leak gate proves the result on the real output.
 */
export function isAdminShellSpecifier(id: string): boolean {
  return /(?:^|\/)components\/shells\/AdminAppShell(?:\.tsx)?$/.test(id);
}
