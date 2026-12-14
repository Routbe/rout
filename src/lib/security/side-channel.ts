/**
 * Side-channel shaping for auth and lookup responses (CEILING-6).
 *
 * Two independent leaks are closed for JSON answers on those endpoints:
 *
 * 1. Size. The exact byte length of e.g. "handle free" vs "handle taken",
 *    or of one auth error vs another, is observable to any network observer
 *    (and to a cross-site timing/size probe) even over TLS. Every shaped
 *    body is padded to a fixed bucket size with trailing JSON whitespace,
 *    which every JSON parser accepts and which changes no field. Bodies
 *    larger than the largest bucket grow by whole largest-bucket steps, so
 *    the observer learns only the bucket index, never the exact length.
 * 2. Time. A fast "no such account" vs a slow "password checked" answer is
 *    a classic enumeration oracle. Shaped answers are held until a timing
 *    class boundary: at least `minMs`, then quantised upward in `quantumMs`
 *    steps. Work that already ran past `capMs` is not held further (holding
 *    a slow database answer even longer buys nothing and risks timeouts);
 *    that residual class is documented in docs/security/DEVICE-BINDING.md.
 *
 * Redirects and non-JSON bodies are deliberately not shaped here: their
 * Location/status already define the class, and padding them would break
 * clients. Callers shape only JSON answers.
 */

/** Fixed response-size buckets in bytes. */
export const PAD_BUCKETS = [512, 1024, 2048, 4096, 8192, 16384] as const;

export type TimingPolicy = { minMs: number; quantumMs: number; capMs: number };

/** Auth + lookup default: 200 ms floor, 100 ms classes, no hold past 2 s. */
export const AUTH_TIMING: TimingPolicy = { minMs: 200, quantumMs: 100, capMs: 2000 };

const encoder = new TextEncoder();

/** Smallest bucket that fits `byteLength`; whole top-bucket steps above it. */
export function padBucketFor(byteLength: number): number {
  for (const bucket of PAD_BUCKETS) if (byteLength <= bucket) return bucket;
  const top = PAD_BUCKETS[PAD_BUCKETS.length - 1]!;
  return Math.ceil(byteLength / top) * top;
}

/**
 * Serialises `value` as JSON padded with trailing spaces to exactly one
 * bucket size. Two values whose serialisations fall in the same bucket
 * produce byte-length-identical output.
 */
export function paddedJsonText(value: unknown): string {
  const json = JSON.stringify(value) ?? "null";
  const bytes = encoder.encode(json).length;
  return json + " ".repeat(padBucketFor(bytes) - bytes);
}

/** Pads an already-serialised JSON text; non-JSON text is returned as-is. */
export function padJsonText(text: string): string {
  try {
    JSON.parse(text);
  } catch {
    return text;
  }
  const bytes = encoder.encode(text).length;
  return text + " ".repeat(Math.max(0, padBucketFor(bytes) - bytes));
}

/**
 * The timing class an elapsed time falls into: the total response time the
 * answer is held to. Elapsed times inside one class are indistinguishable
 * to an observer measuring only total duration.
 */
export function timingClassMs(elapsedMs: number, policy: TimingPolicy = AUTH_TIMING): number {
  if (elapsedMs >= policy.capMs) return elapsedMs;
  const floored = Math.max(elapsedMs, policy.minMs);
  return Math.min(policy.capMs, Math.ceil(floored / policy.quantumMs) * policy.quantumMs);
}

export type Clock = { now: () => number; sleep: (ms: number) => Promise<void> };

const realClock: Clock = {
  now: () => performance.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Waits until the timing class for `startedAtMs` is reached. */
export async function holdToTimingClass(
  startedAtMs: number,
  policy: TimingPolicy = AUTH_TIMING,
  clock: Clock = realClock,
): Promise<void> {
  const elapsed = clock.now() - startedAtMs;
  const wait = timingClassMs(elapsed, policy) - elapsed;
  if (wait > 0) await clock.sleep(wait);
}

/** A JSON response with a bucket-padded body and no-store caching. */
export function paddedJsonResponse(
  value: unknown,
  init: { status?: number; headers?: HeadersInit } = {},
): Response {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (!headers.has("cache-control")) headers.set("cache-control", "no-store");
  headers.delete("content-length");
  return new Response(paddedJsonText(value), { status: init.status ?? 200, headers });
}

/**
 * Shapes an existing response: JSON bodies are bucket-padded, then the
 * answer is held to its timing class. Status, headers (including every
 * Set-Cookie) and non-JSON bodies pass through unchanged. The original
 * response is consumed; callers must not reuse it.
 */
export async function shapeJsonResponse(
  response: Response,
  startedAtMs: number,
  policy: TimingPolicy = AUTH_TIMING,
  clock: Clock = realClock,
): Promise<Response> {
  const contentType = response.headers.get("content-type") ?? "";
  let shaped = response;
  if (contentType.includes("application/json") && response.body) {
    const text = await response.text();
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    // Headers collapses Set-Cookie in some runtimes; re-append each cookie.
    const cookies = response.headers.getSetCookie?.() ?? [];
    if (cookies.length > 0) {
      headers.delete("set-cookie");
      for (const cookie of cookies) headers.append("set-cookie", cookie);
    }
    shaped = new Response(padJsonText(text), {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  await holdToTimingClass(startedAtMs, policy, clock);
  return shaped;
}
