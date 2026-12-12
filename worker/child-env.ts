/**
 * Environment allowlist for child processes that parse untrusted content
 * (ffmpeg in media.ts, Chromium in render.ts).
 *
 * The worker process itself holds OMNI_DATABASE_URL, OMNI_REALTIME_SECRET and
 * the Scaleway storage keys. A parser compromise must not inherit those via
 * the child environment (/proc/<pid>/environ), so children get ONLY the
 * variables below — never a filtered copy of process.env. Anything not named
 * here (database URLs, secrets, tokens, LD_PRELOAD, NODE_OPTIONS, proxy
 * settings, ...) is dropped by construction.
 *
 * CHROMIUM_PATH is deliberately not forwarded: render.ts passes it to
 * Playwright as executablePath, the browser process itself does not need it.
 */
const ALLOWED = ["PATH", "LANG", "LC_ALL", "TZ"] as const;

const FALLBACKS: Record<(typeof ALLOWED)[number], string> = {
  // ffmpeg is spawned by bare name, so PATH must always resolve.
  PATH: "/usr/local/bin:/usr/bin:/bin",
  LANG: "C.UTF-8",
  LC_ALL: "C.UTF-8",
  TZ: "UTC",
};

/** Build the complete environment for a parser child process. */
export function childEnv(source: NodeJS.ProcessEnv = process.env): Record<string, string> {
  // HOME/TMPDIR are pinned, not inherited: the hardened image has a
  // read-only root filesystem and only the /tmp tmpfs is writable, which is
  // where Chromium/ffmpeg caches and temp files belong.
  const env: Record<string, string> = { HOME: "/tmp", TMPDIR: "/tmp" };
  for (const name of ALLOWED) {
    const value = source[name];
    env[name] = value && value.length > 0 ? value : FALLBACKS[name];
  }
  return env;
}
