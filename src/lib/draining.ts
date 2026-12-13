/**
 * Graceful shutdown state for the self-host runtime (zero-Vercel P1b).
 *
 * The Nitro node-server entry had no SIGTERM handling of ours: a deploy or
 * `docker stop` killed in-flight requests and Caddy kept routing to the
 * dying node until the container vanished. On SIGTERM/SIGINT (self-host
 * only) we flip to draining — /api/readyz answers 503 so the load
 * balancer/Caddy health check stops sending new work — wait a bounded
 * grace period for in-flight requests, then exit. A second signal exits
 * immediately. On Vercel this is never installed.
 */
let draining = false;
let installed = false;

export function isDraining(): boolean {
  return draining;
}

/** Test hook: reset module state between cases. */
export function resetDrainingForTest(): void {
  draining = false;
  installed = false;
}

export function beginDraining(): void {
  draining = true;
}

export function installGracefulShutdown(
  env: Record<string, string | undefined> = process.env,
  opts: { graceMs?: number; exit?: (code: number) => void } = {},
): boolean {
  if (env["SELFHOST_ENABLED"] !== "true" || installed) return false;
  installed = true;
  const graceMs = opts.graceMs ?? 25_000;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  let timer: ReturnType<typeof setTimeout> | undefined;
  const onSignal = () => {
    if (draining) {
      if (timer) clearTimeout(timer);
      exit(0);
      return;
    }
    beginDraining();
    timer = setTimeout(() => exit(0), graceMs);
    timer.unref?.();
  };
  process.once("SIGTERM", onSignal);
  process.once("SIGINT", onSignal);
  return true;
}
