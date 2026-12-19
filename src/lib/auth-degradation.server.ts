/**
 * ADR-13: read the agent-owned degradation state file.
 *
 * ROUT_DEGRADATION_STATE_FILE unset -> ONLINE (current deployments are
 * unchanged). Set but missing/unreadable/malformed -> MAINTENANCE
 * (fail closed: the operator configured the mechanism, so a broken
 * state file must never silently re-open auth during a drain).
 * Cached on mtime+size so the hot path is one stat per request.
 */
import { readFileSync, statSync } from "node:fs";
import {
  ONLINE_SNAPSHOT,
  parseDegradationState,
  type DegradationSnapshot,
} from "./auth-degradation";
import { isDraining } from "./draining";

let cache: { key: string; snapshot: DegradationSnapshot } | undefined;

export function currentDegradation(
  env: Record<string, string | undefined> = process.env,
): DegradationSnapshot {
  const path = env["ROUT_DEGRADATION_STATE_FILE"];
  let snapshot: DegradationSnapshot;
  if (!path) {
    snapshot = ONLINE_SNAPSHOT;
  } else {
    try {
      const st = statSync(path);
      const key = `${path}:${st.mtimeMs}:${st.size}`;
      if (cache?.key === key) {
        snapshot = cache.snapshot;
      } else {
        snapshot = parseDegradationState(readFileSync(path, "utf8"));
        cache = { key, snapshot };
      }
    } catch {
      snapshot = { state: "MAINTENANCE", drainDeadline: null, reason: "state_file_missing" };
    }
  }
  // SIGTERM drain (src/lib/draining.ts) is a drain even when the agent
  // state file still says ONLINE: mutations get the JSON contract
  // instead of racing process exit.
  if (snapshot.state === "ONLINE" && isDraining()) {
    return { state: "DRAINING", drainDeadline: null, reason: "sigterm_drain" };
  }
  return snapshot;
}

/** Test hook. */
export function resetDegradationCacheForTest(): void {
  cache = undefined;
}
