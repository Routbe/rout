/** Pure release validation. Reports names and reasons, never configured values. */
export const RELEASE_REQUIRED = [
  "DATABASE_URL", "PUBLIC_ORIGIN",
] as const;

export function validateReleaseEnvironment(env: Record<string, string | undefined>) {
  const issues: { key: string; reason: string }[] = [];
  for (const key of RELEASE_REQUIRED) {
    if (!env[key]?.trim()) issues.push({ key, reason: "Missing required setting" });
  }
  return issues;
}

/**
 * A Vercel production build must pin its isolation mode explicitly.
 * Unset used to mean "all" (admin routes served next to the public site),
 * which is exactly the split-brain failure this gate exists to prevent.
 * VITE_APP_MODE is the build-time pin; APP_MODE, when present, must agree.
 */
export function validateAppModeEnvironment(env: Record<string, string | undefined>) {
  const issues: { key: string; reason: string }[] = [];
  const built = env["VITE_APP_MODE"]?.trim();
  const server = env["APP_MODE"]?.trim();
  if (built !== "public" && built !== "admin") {
    issues.push({ key: "VITE_APP_MODE", reason: "Must be pinned to public or admin for a Vercel build" });
  }
  if (server && server !== built) {
    issues.push({ key: "APP_MODE", reason: "Must match VITE_APP_MODE when set" });
  }
  return issues;
}

/** Canonical public origin used when PUBLIC_ORIGIN is missing or not a credential-free HTTPS URL. */
export const DEFAULT_PUBLIC_ORIGIN = "https://rout.be";

function isSafePublicOrigin(value: string | undefined): boolean {
  if (!value?.trim()) return false;
  try {
    const url = new URL(value.trim());
    return url.protocol === "https:" && !url.username && !url.password;
  } catch { return false; }
}

/** Returns a copy of env whose PUBLIC_ORIGIN falls back to DEFAULT_PUBLIC_ORIGIN. */
export function withReleaseDefaults(env: Record<string, string | undefined>) {
  return isSafePublicOrigin(env.PUBLIC_ORIGIN) ? { ...env } : { ...env, PUBLIC_ORIGIN: DEFAULT_PUBLIC_ORIGIN };
}

/** Invalid optional URL formatting warns without blocking the release. */
export function releaseEnvironmentWarnings(env: Record<string, string | undefined>): string[] {
  // Never include configured values in diagnostics.
  if (!env.PUBLIC_ORIGIN?.trim() || isSafePublicOrigin(env.PUBLIC_ORIGIN)) return [];
  return ["PUBLIC_ORIGIN should be a valid HTTPS URL without credentials; authentication will use its safe fallback."];
}