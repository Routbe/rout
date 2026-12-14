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
  // Key custody (docs/security/OPENBAO-TRANSIT.md): the Vercel bridge is
  // env-KEK only. OpenBao Transit lives on the Phase 5 app-net and is
  // unreachable from Vercel by construction, so a transit provider here is
  // a misconfiguration that would fail closed at runtime; refuse it at
  // build time instead. The admin deployment never holds a vault or PSP
  // KEK, in any form.
  const provider = env["ROUT_KEK_PROVIDER"]?.trim();
  if (provider && provider !== "env") {
    issues.push({ key: "ROUT_KEK_PROVIDER", reason: "Must be unset or env on Vercel; openbao-transit is Phase 5 only" });
  }
  if (env["OPENBAO_ADDR"]?.trim()) {
    issues.push({ key: "OPENBAO_ADDR", reason: "Must not be set on Vercel; OpenBao is Phase 5 app-net only" });
  }
  if (built === "admin") {
    for (const key of ["ROUT_VAULT_KEK", "PSP_ENCRYPTION_KEY"]) {
      if (env[key]?.trim()) issues.push({ key, reason: "Must never be set on the admin deployment" });
    }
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