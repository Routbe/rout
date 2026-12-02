/** External scheduler entrypoint; uses the same authenticated cleanup as the web scheduler. */
export async function runNightly(env: Record<string, string | undefined>, send: typeof fetch = fetch): Promise<number> {
  const secret = env["CRON_SECRET"];
  if (!secret || secret.length < 32) return 1;
  try {
    const origin = new URL(env["CLEANUP_ORIGIN"] ?? "http://app:3000");
    if (origin.username || origin.password || origin.search || origin.hash || origin.pathname !== "/") return 1;
    if (origin.protocol !== "https:" && !(origin.protocol === "http:" && ["app", "127.0.0.1", "localhost"].includes(origin.hostname))) return 1;
    const response = await send(new URL("/api/public/cron/cleanup-assets", origin), {
      method: "POST", headers: { authorization: `Bearer ${secret}` }, redirect: "manual",
      signal: AbortSignal.timeout(600_000),
    });
    if (response.status !== 200) return 1;
    const body = await response.json() as { ok?: unknown };
    return body.ok === true ? 0 : 1;
  } catch { return 1; }
}

if ((import.meta as ImportMeta & { main?: boolean }).main) {
  process.exitCode = await runNightly(process.env);
  console.log(process.exitCode === 0 ? "cleanup_ok" : "cleanup_failed");
}