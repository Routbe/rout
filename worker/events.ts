import { verifyOmniTicket } from "../src/lib/omni-realtime";

/**
 * Hard limits for the public /events SSE endpoint (fail closed).
 *
 * A ticket is reusable until it expires (<=300 s, see omni-realtime.ts), so
 * ticket auth alone does not bound connections: without these caps one
 * logged-in account — or an unauthenticated flood that never passes ticket
 * verification — could hold unbounded streams/timers on this single worker.
 *
 * - perUserConnections: concurrent streams per account. The Studio client
 *   needs one; three leaves room for extra tabs/devices.
 * - globalConnections: concurrent streams on this worker instance. Sized
 *   against the compose limits (2 GiB, pids_limit 512); every stream holds
 *   a socket plus heartbeat/expiry timers for at most the ticket lifetime.
 * - Attempt rates are fixed-window (windowMs), counted BEFORE ticket
 *   verification for IP/global so unauthenticated floods are throttled too,
 *   and after verification per user so reconnect churn is bounded. A legit
 *   client connects once per ticket lifetime (300 s) plus its CORS
 *   preflight, so these ceilings are far above normal use, including
 *   several users behind one NAT address.
 *
 * Rejections: 429 + Retry-After for rate limits and the per-user cap,
 * 503 + Retry-After when the global connection cap is reached. Slots free
 * on disconnect and at the latest when the ticket expires.
 */
export const EVENT_LIMITS = {
  perUserConnections: 3,
  globalConnections: 512,
  windowMs: 60_000,
  perIpAttempts: 120,
  perUserAttempts: 30,
  globalAttempts: 600,
  capRetryAfterSeconds: 30,
} as const;

export type EventLimits = { [K in keyof typeof EVENT_LIMITS]: number };

type Connection = { controller: ReadableStreamDefaultController<Uint8Array> | null };
type Bucket = { count: number; resetAt: number };

/**
 * Client address for rate limiting. Caddy overwrites X-Real-IP and
 * X-Forwarded-For with the real remote host and the worker port is not
 * published, so these headers are edge-set in the compose deployment.
 * Anything malformed collapses into one shared "unknown" bucket instead of
 * minting a fresh bucket per spoofed value.
 */
function clientIp(request: Request): string {
  const raw = request.headers.get("x-real-ip") ?? request.headers.get("x-forwarded-for")?.split(",")[0] ?? "";
  const ip = raw.trim().toLowerCase();
  return ip.length <= 45 && /^[0-9a-f:.]+$/.test(ip) ? ip : "unknown";
}

export class EventHub {
  private clients = new Map<string, Set<Connection>>();
  private totalConnections = 0;
  private buckets = new Map<string, Bucket>();
  private readonly limits: EventLimits;
  private readonly now: () => number;

  constructor(limits: Partial<EventLimits> = {}, now: () => number = Date.now) {
    this.limits = { ...EVENT_LIMITS, ...limits };
    this.now = now;
  }

  reconcile() {
    for (const userId of this.clients.keys()) this.publish(userId, "reconnected");
  }

  publish(userId: string, id: string) {
    const data = new TextEncoder().encode(`event: job\ndata: ${JSON.stringify({ id })}\n\n`);
    for (const client of this.clients.get(userId) ?? []) {
      if (!client.controller) continue;
      try { client.controller.enqueue(data); } catch { this.release(userId, client); }
    }
  }

  /** Fixed-window counter; returns Retry-After seconds when over the limit. */
  private hit(key: string, limit: number): number | null {
    const now = this.now();
    const bucket = this.buckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      this.buckets.set(key, { count: 1, resetAt: now + this.limits.windowMs });
      // Opportunistic cleanup, same pattern as src/lib/rate-limit.server.ts.
      // Bucket creation is itself bounded: the global attempt cap is hit
      // before any per-IP/per-user bucket is created.
      if (this.buckets.size > 500) {
        for (const [k, v] of this.buckets) if (now >= v.resetAt) this.buckets.delete(k);
      }
      return null;
    }
    bucket.count += 1;
    return bucket.count > limit ? Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)) : null;
  }

  private release(userId: string, connection: Connection) {
    const clients = this.clients.get(userId);
    if (!clients?.delete(connection)) return;
    this.totalConnections -= 1;
    if (!clients.size) this.clients.delete(userId);
  }

  async handle(request: Request, origin: string, audience: string, secret: string): Promise<Response> {
    const headers = { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Headers": "Authorization", Vary: "Origin", "Cache-Control": "no-store" };
    const reject = (status: number, retryAfter: number) =>
      new Response(null, { status, headers: { ...headers, "Retry-After": String(retryAfter) } });
    if (request.headers.get("origin") !== origin) return new Response(null, { status: 403 });
    if (request.method !== "POST" && request.method !== "OPTIONS") return new Response(null, { status: 405, headers });
    // Throttle before ticket verification so unauthenticated floods (and
    // preflight floods) are bounded too. Global first: it bounds how many
    // per-IP buckets a flood can create.
    const globalRetry = this.hit("attempts:global", this.limits.globalAttempts);
    if (globalRetry !== null) return reject(429, globalRetry);
    const ipRetry = this.hit(`attempts:ip:${clientIp(request)}`, this.limits.perIpAttempts);
    if (ipRetry !== null) return reject(429, ipRetry);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
    const ticket = await verifyOmniTicket(token, audience, secret);
    if (!ticket) return new Response(null, { status: 401, headers });
    const userRetry = this.hit(`attempts:user:${ticket.sub}`, this.limits.perUserAttempts);
    if (userRetry !== null) return reject(429, userRetry);
    // Reserve the slot synchronously, before the stream exists, so parallel
    // connects cannot race past either cap.
    if ((this.clients.get(ticket.sub)?.size ?? 0) >= this.limits.perUserConnections) {
      return reject(429, this.limits.capRetryAfterSeconds);
    }
    if (this.totalConnections >= this.limits.globalConnections) {
      return reject(503, this.limits.capRetryAfterSeconds);
    }
    const connection: Connection = { controller: null };
    const clients = this.clients.get(ticket.sub) ?? new Set<Connection>();
    clients.add(connection); this.clients.set(ticket.sub, clients);
    this.totalConnections += 1;
    let cleanup = () => {};
    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        connection.controller = controller;
        let closed = false;
        const close = () => { if (closed) return; closed = true; clearInterval(heartbeat); clearTimeout(expiry); this.release(ticket.sub, connection); request.signal.removeEventListener("abort", close); try { controller.close(); } catch {} };
        const heartbeat = setInterval(() => { try { controller.enqueue(new TextEncoder().encode(": heartbeat\n\n")); } catch { close(); } }, 20_000);
        const expiry = setTimeout(close, Math.max(1, ticket.exp * 1000 - Date.now()));
        cleanup = close; request.signal.addEventListener("abort", close, { once: true });
        if (request.signal.aborted) { close(); return; }
        controller.enqueue(new TextEncoder().encode("event: connected\ndata: {}\n\n"));
      }, cancel: () => cleanup(),
    });
    return new Response(stream, { headers: { ...headers, "Content-Type": "text/event-stream", "X-Accel-Buffering": "no" } });
  }
}
