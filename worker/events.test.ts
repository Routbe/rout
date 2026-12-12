import { test, expect } from "bun:test";
import { EventHub, EVENT_LIMITS } from "./events";
import { signOmniTicket } from "../src/lib/omni-realtime";

const SECRET = "test-only-event-secret-more-than-32-chars";
const ORIGIN = "https://rout.be";
const AUDIENCE = "https://events.rout.be";
const user = (n: number) => `${String(n).padStart(8, "0")}-1111-4111-8111-111111111111`;

async function connect(hub: EventHub, userId: string, ip = "192.0.2.1") {
  const abort = new AbortController();
  const ticket = await signOmniTicket(userId, AUDIENCE, SECRET);
  const request = new Request(`${AUDIENCE}/events`, {
    method: "POST",
    headers: { Origin: ORIGIN, Authorization: `Bearer ${ticket}`, "X-Real-IP": ip },
    signal: abort.signal,
  });
  const response = await hub.handle(request, ORIGIN, AUDIENCE, SECRET);
  return { response, close: async () => { abort.abort(); await response.body?.cancel().catch(() => {}); } };
}

function unauthenticated(hub: EventHub, ip: string, method = "POST") {
  const request = new Request(`${AUDIENCE}/events`, { method, headers: { Origin: ORIGIN, "X-Real-IP": ip } });
  return hub.handle(request, ORIGIN, AUDIENCE, SECRET);
}

test("documented default limits are the hard caps", () => {
  expect(EVENT_LIMITS.perUserConnections).toBe(3);
  expect(EVENT_LIMITS.globalConnections).toBe(512);
  expect(EVENT_LIMITS.perIpAttempts).toBe(120);
  expect(EVENT_LIMITS.perUserAttempts).toBe(30);
  expect(EVENT_LIMITS.globalAttempts).toBe(600);
  expect(EVENT_LIMITS.windowMs).toBe(60_000);
});

test("per-user connection cap rejects with 429 and frees on disconnect", async () => {
  const hub = new EventHub({ perUserConnections: 2 });
  const first = await connect(hub, user(1));
  const second = await connect(hub, user(1));
  expect(first.response.status).toBe(200);
  expect(second.response.status).toBe(200);
  // Same reusable ticket, third concurrent stream: hard cap.
  const third = await connect(hub, user(1));
  expect(third.response.status).toBe(429);
  expect(third.response.headers.get("retry-after")).toBe(String(EVENT_LIMITS.capRetryAfterSeconds));
  // Another user is unaffected by this user's cap.
  const other = await connect(hub, user(2));
  expect(other.response.status).toBe(200);
  // Disconnect frees the slot.
  await first.close();
  await new Promise((resolve) => setTimeout(resolve, 10));
  const retry = await connect(hub, user(1));
  expect(retry.response.status).toBe(200);
  await Promise.all([second.close(), other.close(), retry.close()]);
});

test("global connection cap rejects with 503 across users", async () => {
  const hub = new EventHub({ perUserConnections: 10, globalConnections: 2 });
  const first = await connect(hub, user(1));
  const second = await connect(hub, user(2));
  const third = await connect(hub, user(3));
  expect(first.response.status).toBe(200);
  expect(second.response.status).toBe(200);
  expect(third.response.status).toBe(503);
  expect(third.response.headers.get("retry-after")).toBe(String(EVENT_LIMITS.capRetryAfterSeconds));
  await Promise.all([first.close(), second.close()]);
});

test("unauthenticated attempts are rate limited per IP before ticket verification", async () => {
  const hub = new EventHub({ perIpAttempts: 3 });
  for (let i = 0; i < 3; i++) expect((await unauthenticated(hub, "192.0.2.9")).status).toBe(401);
  const limited = await unauthenticated(hub, "192.0.2.9");
  expect(limited.status).toBe(429);
  expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
  // A different source address still reaches ticket verification.
  expect((await unauthenticated(hub, "192.0.2.10")).status).toBe(401);
  // Preflight floods count towards the same per-IP budget.
  const preflight = new EventHub({ perIpAttempts: 2 });
  expect((await unauthenticated(preflight, "192.0.2.11", "OPTIONS")).status).toBe(204);
  expect((await unauthenticated(preflight, "192.0.2.11", "OPTIONS")).status).toBe(204);
  expect((await unauthenticated(preflight, "192.0.2.11", "OPTIONS")).status).toBe(429);
});

test("global attempt rate limit bounds floods from many addresses", async () => {
  const hub = new EventHub({ globalAttempts: 3, perIpAttempts: 100 });
  for (let i = 0; i < 3; i++) expect((await unauthenticated(hub, `192.0.2.${20 + i}`)).status).toBe(401);
  expect((await unauthenticated(hub, "192.0.2.99")).status).toBe(429);
});

test("per-user attempt rate limit bounds reconnect churn", async () => {
  const hub = new EventHub({ perUserAttempts: 2 });
  for (let i = 0; i < 2; i++) {
    const attempt = await connect(hub, user(1));
    expect(attempt.response.status).toBe(200);
    await attempt.close();
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  expect((await connect(hub, user(1))).response.status).toBe(429);
  // Another user can still connect.
  const other = await connect(hub, user(2));
  expect(other.response.status).toBe(200);
  await other.close();
});

test("attempt window resets after windowMs", async () => {
  let now = 1_000_000;
  const hub = new EventHub({ perIpAttempts: 1, windowMs: 60_000 }, () => now);
  expect((await unauthenticated(hub, "192.0.2.30")).status).toBe(401);
  expect((await unauthenticated(hub, "192.0.2.30")).status).toBe(429);
  now += 60_001;
  expect((await unauthenticated(hub, "192.0.2.30")).status).toBe(401);
});
