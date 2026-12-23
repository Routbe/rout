import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * IPv4 forcing regression (PR #288): nft egress pins only the IPv4 A records
 * of mail.infomaniak.com for the admin bridge. If SMTP resolution were
 * AAAA-first, the IPv6 attempt would be dropped by nft and stall until the
 * hard timeout. Both connect paths must therefore pass family: 4.
 *
 * The fake connect below models exactly that resolver behaviour: without
 * family: 4 it returns a silent socket (the dropped-AAAA stall, only the
 * timeout ends it); with family: 4 the IPv4 attempt fails fast. Removing
 * family: 4 from either path turns the fast refusal into a timeout and
 * fails these tests.
 */
const mocks = vi.hoisted(() => {
  type Handler = (...args: never[]) => void;
  class FakeSocket {
    handlers = new Map<string, Handler[]>();
    on(ev: string, fn: Handler) {
      this.handlers.set(ev, [...(this.handlers.get(ev) ?? []), fn]);
      return this;
    }
    once(ev: string, fn: Handler) {
      return this.on(ev, fn);
    }
    removeAllListeners(ev?: string) {
      if (ev) this.handlers.delete(ev);
      else this.handlers.clear();
      return this;
    }
    write() {}
    destroy() {}
    emit(ev: string, ...args: unknown[]) {
      for (const fn of this.handlers.get(ev) ?? []) (fn as (...a: unknown[]) => void)(...args);
    }
  }
  const connect = (opts: { family?: number }) => {
    const socket = new FakeSocket();
    if (opts.family === 4) {
      // IPv4 path reached: fail fast instead of greeting, so the test can
      // distinguish "connected over IPv4" from "stalled on dropped AAAA".
      queueMicrotask(() => socket.emit("error", new Error("IPv4 connect refused (test)")));
    }
    // family !== 4: silent socket = AAAA attempt dropped by nft; only the
    // hard SMTP timeout would end the send.
    return socket;
  };
  return {
    tlsConnect: vi.fn(connect),
    netConnect: vi.fn(connect),
    dnsLookup: vi.fn(
      (_host: string, _opts: unknown, cb: (e: null, address: string, family: number) => void) =>
        cb(null, "83.166.143.44", 4),
    ),
  };
});

vi.mock("node:tls", () => ({ connect: mocks.tlsConnect }));
vi.mock("node:net", () => ({ connect: mocks.netConnect }));
vi.mock("node:dns", () => ({ lookup: mocks.dnsLookup }));

import { sendViaSmtp } from "./smtp.server";

const cfg = (port: number) => ({
  host: "mail.infomaniak.com",
  port,
  user: "auth@rout.be",
  pass: "test-pass",
  timeoutMs: 500,
});
const envelope = { from: "auth@rout.be", to: "rcpt@example.org" };

describe("SMTP connect forces IPv4 (nft 465 pin is IPv4-only)", () => {
  beforeEach(() => {
    mocks.tlsConnect.mockClear();
    mocks.netConnect.mockClear();
    mocks.dnsLookup.mockClear();
  });

  // The lookup handed to connect must itself pin family: 4, so resolution
  // can never return an AAAA record for the connect to stall on.
  const expectLookupPinsIpv4 = (opts: { lookup?: unknown }) => {
    expect(typeof opts.lookup).toBe("function");
    const cb = vi.fn();
    (opts.lookup as (h: string, o: unknown, c: unknown) => void)("mail.infomaniak.com", {}, cb);
    expect(mocks.dnsLookup).toHaveBeenCalledWith(
      "mail.infomaniak.com",
      expect.objectContaining({ family: 4 }),
      expect.any(Function),
    );
    expect(cb).toHaveBeenCalledWith(null, "83.166.143.44", 4);
  };

  it("465 implicit TLS passes family: 4 and cannot stall on AAAA-first", async () => {
    const started = Date.now();
    await expect(sendViaSmtp(cfg(465), envelope, "Subject: t\r\n\r\nbody")).rejects.toThrow(
      "IPv4 connect refused (test)",
    );
    expect(Date.now() - started).toBeLessThan(500);
    expect(mocks.tlsConnect).toHaveBeenCalledTimes(1);
    expect(mocks.tlsConnect.mock.calls[0][0]).toMatchObject({
      host: "mail.infomaniak.com",
      port: 465,
      servername: "mail.infomaniak.com",
      family: 4,
    });
    expectLookupPinsIpv4(mocks.tlsConnect.mock.calls[0][0] as { lookup?: unknown });
    expect(mocks.netConnect).not.toHaveBeenCalled();
  });

  it("587 STARTTLS plain connect passes family: 4 and cannot stall on AAAA-first", async () => {
    const started = Date.now();
    await expect(sendViaSmtp(cfg(587), envelope, "Subject: t\r\n\r\nbody")).rejects.toThrow(
      "IPv4 connect refused (test)",
    );
    expect(Date.now() - started).toBeLessThan(500);
    expect(mocks.netConnect).toHaveBeenCalledTimes(1);
    expect(mocks.netConnect.mock.calls[0][0]).toMatchObject({
      host: "mail.infomaniak.com",
      port: 587,
      family: 4,
    });
    expectLookupPinsIpv4(mocks.netConnect.mock.calls[0][0] as { lookup?: unknown });
    expect(mocks.tlsConnect).not.toHaveBeenCalled();
  });
});
