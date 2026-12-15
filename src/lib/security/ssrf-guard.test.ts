// @vitest-environment node
import { EventEmitter } from "node:events";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  request: vi.fn(),
  responses: [] as { status: number; headers?: Record<string, string>; chunks?: Uint8Array[] }[],
  calls: [] as { url: URL; options: Record<string, unknown> }[],
}));

vi.mock("@/lib/safe-fetch.server", () => ({
  resolvePublicHost: vi.fn(async (host: string) => {
    // Simuleer DNS: bekende publieke host ok, privé/loopback geblokkeerd.
    if (host === "mastodon.social" || host === "example.org" || host === "other.example")
      return [{ address: "93.184.216.34", family: 4 }];
    return null;
  }),
}));
vi.mock("node:https", () => ({ default: { request: mocks.request } }));

import {
  OutboundTooLargeError,
  SsrfBlockedError,
  pinnedOutboundFetch,
  validateOutboundUrl,
  validateOutboundUrlWithAddresses,
} from "./ssrf-guard.server";

beforeEach(() => {
  mocks.responses = [];
  mocks.calls = [];
  mocks.request.mockReset();
  mocks.request.mockImplementation(
    (url: URL, options: Record<string, unknown>, cb: (res: unknown) => void) => {
      mocks.calls.push({ url, options });
      const req = new EventEmitter() as EventEmitter & {
        end: () => void;
        write: () => void;
        destroy: () => void;
      };
      req.write = () => undefined;
      req.destroy = vi.fn();
      req.end = () => {
        const spec = mocks.responses.shift();
        if (!spec) throw new Error("no fake response queued");
        cb({
          statusCode: spec.status,
          statusMessage: "",
          headers: spec.headers ?? { "content-type": "application/json" },
          destroy: vi.fn(),
          async *[Symbol.asyncIterator]() {
            for (const chunk of spec.chunks ?? []) yield chunk;
          },
        });
      };
      return req;
    },
  );
});

describe("validateOutboundUrl", () => {
  it("blokkeert http://localhost keihard", async () => {
    await expect(validateOutboundUrl("http://localhost/admin")).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
  });

  it("blokkeert http://127.0.0.1 (loopback)", async () => {
    await expect(validateOutboundUrl("http://127.0.0.1:8080/")).rejects.toThrow(/https/);
  });

  it("blokkeert het cloud-metadata-adres 169.254.169.254", async () => {
    await expect(
      validateOutboundUrl("http://169.254.169.254/latest/meta-data"),
    ).rejects.toBeInstanceOf(SsrfBlockedError);
    await expect(
      validateOutboundUrl("https://169.254.169.254/latest/meta-data"),
    ).rejects.toBeInstanceOf(SsrfBlockedError);
  });

  it("blokkeert niet-http schema's (file, gopher, ftp)", async () => {
    await expect(validateOutboundUrl("file:///etc/passwd")).rejects.toThrow(/https/);
    await expect(validateOutboundUrl("gopher://internal/")).rejects.toThrow(/https/);
    await expect(validateOutboundUrl("ftp://internal/")).rejects.toThrow(/https/);
  });

  it("blokkeert privé-hosts die via DNS naar binnen resolven", async () => {
    await expect(validateOutboundUrl("https://internal.corp/")).rejects.toThrow(
      /restricted|Invalid/,
    );
  });

  it("blokkeert niet-standaard poorten", async () => {
    await expect(validateOutboundUrl("https://mastodon.social:8443/")).rejects.toThrow(/port/);
  });

  it("laat legitieme externe https-domeinen door", async () => {
    const url = await validateOutboundUrl("https://mastodon.social/api/v1/apps");
    expect(url.hostname).toBe("mastodon.social");
    expect(url.protocol).toBe("https:");
  });

  it("returns the validated addresses for IP pinning", async () => {
    const { url, addresses } = await validateOutboundUrlWithAddresses(
      "https://example.org/meta.json",
    );
    expect(url.hostname).toBe("example.org");
    expect(addresses).toEqual([{ address: "93.184.216.34", family: 4 }]);
    await expect(
      validateOutboundUrlWithAddresses("https://internal.corp/meta.json"),
    ).rejects.toBeInstanceOf(SsrfBlockedError);
  });

  it("geeft een duidelijke fout bij ongeldige URLs", async () => {
    await expect(validateOutboundUrl("niet-een-url")).rejects.toThrow(/Invalid URL/);
  });
});

describe("pinnedOutboundFetch (central egress guard)", () => {
  it("connects only to the validated address set, SNI/Host preserved", async () => {
    mocks.responses = [{ status: 200, chunks: [new TextEncoder().encode("{}")] }];
    const res = await pinnedOutboundFetch("https://example.org/hook", { method: "POST", body: "{}" });
    expect(res.status).toBe(200);
    const { options } = mocks.calls[0]!;
    expect(options["servername"]).toBe("example.org");
    expect(options["agent"]).toBe(false);
    const lookup = options["lookup"] as (
      host: string,
      opts: { all: boolean },
      cb: (err: Error | null, addresses?: unknown) => void,
    ) => void;
    // Rebinding attempt: any other hostname is refused, never resolved.
    const err = await new Promise((resolve) =>
      lookup("169.254.169.254", { all: true }, (e) => resolve(e)),
    );
    expect(err).toBeInstanceOf(Error);
    const addresses = await new Promise((resolve, reject) =>
      lookup("example.org", { all: true }, (e, a) => (e ? reject(e) : resolve(a))),
    );
    expect(addresses).toEqual([{ address: "93.184.216.34", family: 4 }]);
  });

  it("never connects to a metadata/private target (webhook SSRF)", async () => {
    await expect(pinnedOutboundFetch("https://169.254.169.254/latest/meta-data")).rejects.toBeInstanceOf(SsrfBlockedError);
    await expect(pinnedOutboundFetch("https://internal.corp/hook", { method: "POST", body: "{}" })).rejects.toBeInstanceOf(SsrfBlockedError);
    expect(mocks.calls).toHaveLength(0);
  });

  it("refuses redirects by default and revalidates followed hops", async () => {
    mocks.responses = [{ status: 302, headers: { location: "https://internal.corp/" } }];
    const res = await pinnedOutboundFetch("https://example.org/start");
    expect(res.status).toBe(302);
    expect(mocks.calls).toHaveLength(1);

    mocks.responses = [{ status: 302, headers: { location: "https://internal.corp/" } }];
    await expect(
      pinnedOutboundFetch("https://example.org/start", {}, { maxRedirects: 3 }),
    ).rejects.toBeInstanceOf(SsrfBlockedError);
    expect(mocks.calls).toHaveLength(2); // second hop never connected

    mocks.responses = [{ status: 302, headers: { location: "http://other.example/" } }];
    await expect(
      pinnedOutboundFetch("https://example.org/start", {}, { maxRedirects: 3 }),
    ).rejects.toThrow(/https/);
  });

  it("never turns a POST into a GET on redirect, and drops auth cross-origin", async () => {
    mocks.responses = [{ status: 302, headers: { location: "https://other.example/hook" } }];
    await expect(
      pinnedOutboundFetch("https://example.org/hook", { method: "POST", body: "{}" }, { maxRedirects: 3 }),
    ).rejects.toThrow(/Redirect refused/);

    // A 307/308 replay keeps the body, so it may only stay on the same
    // origin: cross-origin it would hand the payload (and any secret in
    // it) to a host the caller never chose.
    mocks.responses = [{ status: 307, headers: { location: "https://other.example/hook" } }];
    await expect(
      pinnedOutboundFetch(
        "https://example.org/hook",
        { method: "POST", body: "{}", headers: { authorization: "Bearer secret" } },
        { maxRedirects: 3 },
      ),
    ).rejects.toThrow(/Redirect refused/);

    mocks.responses = [
      { status: 307, headers: { location: "https://example.org/hook2" } },
      { status: 200, chunks: [new TextEncoder().encode("ok")] },
    ];
    const res = await pinnedOutboundFetch(
      "https://example.org/hook",
      { method: "POST", body: "{}", headers: { authorization: "Bearer secret" } },
      { maxRedirects: 3 },
    );
    expect(res.status).toBe(200);
    const sameOriginHeaders = mocks.calls.at(-1)!.options["headers"] as Record<string, string>;
    expect(sameOriginHeaders["authorization"]).toBe("Bearer secret");
  });

  it("drops every credential header on a cross-origin redirect, not only Authorization", async () => {
    mocks.responses = [
      { status: 302, headers: { location: "https://other.example/hook" } },
      { status: 200, chunks: [new TextEncoder().encode("ok")] },
    ];
    const res = await pinnedOutboundFetch(
      "https://example.org/hook",
      {
        headers: {
          authorization: "Bearer secret",
          cookie: "session=secret",
          "x-api-key": "secret",
          "x-rout-signature": "t=1,v1=secret",
          "proxy-authorization": "Basic secret",
          accept: "application/json",
        },
      },
      { maxRedirects: 3 },
    );
    expect(res.status).toBe(200);
    const secondHeaders = mocks.calls.at(-1)!.options["headers"] as Record<string, string>;
    for (const name of ["authorization", "cookie", "x-api-key", "x-rout-signature", "proxy-authorization"])
      expect(secondHeaders[name], name).toBeUndefined();
    expect(secondHeaders["accept"]).toBe("application/json");
    expect(secondHeaders["host"]).toBe("other.example");
  });

  it("aborts a chunked body over the cap", async () => {
    mocks.responses = [
      { status: 200, chunks: [new Uint8Array(600_000), new Uint8Array(600_000)] },
    ];
    await expect(pinnedOutboundFetch("https://example.org/big")).rejects.toBeInstanceOf(
      OutboundTooLargeError,
    );
  });
});
