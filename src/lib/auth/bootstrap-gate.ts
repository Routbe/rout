/**
 * First-admin claim gate (APP_MODE-elimination preflight, option B).
 *
 * `claimFirstAdmin` is registered in every build, including the unpinned
 * "all" mode where public and admin surfaces share one process. The claim
 * therefore refuses unless the deployment mode is explicitly pinned
 * (public or admin, build-time and runtime agreeing) AND a bootstrap
 * token of at least 32 characters is configured. Unset, "all", invalid
 * or conflicting mode values are all refusals — never a default.
 */
export type BootstrapClaimGate =
  | { ok: true; mode: "public" | "admin" }
  | { ok: false; reason: "mode_unpinned" | "mode_conflict" | "token_unconfigured" };

const pinned = (v: string | undefined): "public" | "admin" | null =>
  v === "public" || v === "admin" ? v : null;

export function bootstrapClaimGate(env: Record<string, string | undefined>): BootstrapClaimGate {
  const built = pinned(env["VITE_APP_MODE"]);
  const runtime = pinned(env["APP_MODE"]);
  // A set-but-unpinned value ("all", typo) is a refusal, not an absence:
  // only a truly unset variable may defer to the other source.
  if ((env["VITE_APP_MODE"] && !built) || (env["APP_MODE"] && !runtime)) {
    return { ok: false, reason: "mode_unpinned" };
  }
  if (built && runtime && built !== runtime) {
    return { ok: false, reason: "mode_conflict" };
  }
  const mode = built ?? runtime;
  if (!mode) return { ok: false, reason: "mode_unpinned" };
  if ((env["ADMIN_BOOTSTRAP_TOKEN"]?.trim().length ?? 0) < 32) {
    return { ok: false, reason: "token_unconfigured" };
  }
  return { ok: true, mode };
}
