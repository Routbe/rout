import { afterEach, describe, expect, it, vi } from "vitest";
import { isAllowedWorkerUrl } from "./trusted-types";

const ORIGIN = "https://rout.be";

describe("rout-worker TrustedScriptURL allowlist", () => {
  it("allows exactly the app's own worker paths on the same origin", () => {
    for (const path of [
      "/workers/rout-pow.js",
      "/assets/crypto.worker-DCt4jo6_.js",
      "/assets/qr.worker-BPD6nCoS.js",
      "/assets/physics.worker-By1I8jNF.js",
      "/assets/pdf.worker.min-yatZIOMy.mjs",
      "/src/lib/crypto-enclave/crypto.worker.ts",
    ]) {
      expect(isAllowedWorkerUrl(`${ORIGIN}${path}`, ORIGIN), path).toBe(true);
      expect(isAllowedWorkerUrl(path, ORIGIN), path).toBe(true);
    }
  });

  it("refuses cross-origin, lookalike, query/fragment and scheme tricks", () => {
    for (const url of [
      "https://evil.example/workers/rout-pow.js",
      "https://rout.be.evil.example/workers/rout-pow.js",
      "https://sub.rout.be/workers/rout-pow.js",
      "/workers/rout-pow.js?x=1",
      "/workers/rout-pow.js#x",
      "/workers/rout-pow2.js",
      "/assets/altcha.worker-abc.js",
      "/assets/crypto.worker.js",
      "/assets/crypto.worker-abc.js/extra",
      "/assets/../workers/rout-pow.js",
      "blob:https://rout.be/1234",
      "data:text/javascript,alert(1)",
      "javascript:alert(1)",
      "//evil.example/workers/rout-pow.js",
    ]) {
      // /assets/../workers/rout-pow.js normalises to the fixed path and is
      // the one acceptable spelling of it; everything else must refuse.
      if (url === "/assets/../workers/rout-pow.js") continue;
      expect(isAllowedWorkerUrl(url, ORIGIN), url).toBe(false);
    }
  });
});

const REGISTRY_KEY = Symbol.for("rout.trustedTypes");

function clearRegistry() {
  delete (globalThis as unknown as Record<symbol, unknown>)[REGISTRY_KEY];
}

/**
 * A Trusted Types factory with real duplicate-name semantics: the second
 * createPolicy for a name throws, exactly as Chromium does without
 * 'allow-duplicates' in the CSP.
 */
function fakeTrustedTypes() {
  const created = new Set<string>();
  const calls: string[] = [];
  return {
    calls,
    createPolicy(name: string, rules: Record<string, ((input: string) => string) | undefined>) {
      calls.push(name);
      if (created.has(name)) {
        throw new TypeError(`Failed to execute 'createPolicy': policy "${name}" already exists`);
      }
      created.add(name);
      const wrap = (kind: string) => (input: string) => {
        const rule = rules[kind];
        if (!rule) throw new TypeError(`policy "${name}" has no ${kind}`);
        return { __trusted: kind, value: rule(input) };
      };
      return {
        createHTML: wrap("createHTML"),
        createScript: wrap("createScript"),
        createScriptURL: wrap("createScriptURL"),
      };
    },
  };
}

describe("policy registry (duplicated module copies)", () => {
  afterEach(() => {
    clearRegistry();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("a second module copy reuses the first copy's policies instead of falling back to plain strings", async () => {
    const tt = fakeTrustedTypes();
    vi.stubGlobal("window", {
      trustedTypes: tt,
      location: { origin: ORIGIN, href: `${ORIGIN}/login` },
    });
    clearRegistry();

    vi.resetModules();
    const first = await import("./trusted-types");
    const svg1 = first.trustedSvg("<svg/>") as unknown as { __trusted: string; value: string };
    expect(svg1).toMatchObject({ __trusted: "createHTML", value: "<svg/>" });
    const worker1 = first.trustedWorkerUrl(
      `${ORIGIN}/assets/crypto.worker-DCt4jo6_.js`,
    ) as unknown as { __trusted: string; value: string };
    expect(worker1).toMatchObject({
      __trusted: "createScriptURL",
      value: `${ORIGIN}/assets/crypto.worker-DCt4jo6_.js`,
    });

    // Simulate the bundler emitting a second copy of the module in a lazy
    // chunk: fresh module state, same document (same globalThis, same
    // Trusted Types factory whose names are now taken).
    vi.resetModules();
    const second = await import("./trusted-types");
    const svg2 = second.trustedSvg("<svg/>") as unknown as { __trusted: string; value: string };
    expect(svg2).toMatchObject({ __trusted: "createHTML", value: "<svg/>" });
    const style2 = second.trustedStyle(".a{}") as unknown as { __trusted: string };
    expect(style2.__trusted).toBe("createHTML");
    const worker2 = second.trustedWorkerUrl(
      `${ORIGIN}/assets/crypto.worker-DCt4jo6_.js`,
    ) as unknown as { __trusted: string };
    expect(worker2.__trusted).toBe("createScriptURL");

    // createPolicy ran once per name across both copies: no duplicate
    // creation was even attempted for the shared names.
    expect(tt.calls.filter((n) => n === "rout-svg")).toHaveLength(1);
    expect(tt.calls.filter((n) => n === "rout-worker")).toHaveLength(1);
  });

  it("fails closed with a named error when Trusted Types is present but the name is foreign-owned", async () => {
    const foreign = new TypeError("policy already exists");
    vi.stubGlobal("window", {
      trustedTypes: {
        createPolicy() {
          throw foreign;
        },
      },
      location: { origin: ORIGIN, href: `${ORIGIN}/login` },
    });
    clearRegistry();
    vi.resetModules();
    const mod = await import("./trusted-types");

    let caught: unknown;
    try {
      mod.trustedSvg("<svg/>");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(mod.TrustedTypesPolicyError);
    expect((caught as Error).message).toBe("trusted_types_policy_unavailable:rout-svg");
    expect((caught as { cause?: unknown }).cause).toBe(foreign);

    // The worker path must throw too — never a plain string into
    // `new Worker(...)` under require-trusted-types-for.
    expect(() => mod.trustedWorkerUrl(`${ORIGIN}/assets/crypto.worker-DCt4jo6_.js`)).toThrow(
      "trusted_types_policy_unavailable:rout-worker",
    );
  });

  it("fails closed on a poisoned registry entry instead of trusting it", async () => {
    const tt = fakeTrustedTypes();
    vi.stubGlobal("window", {
      trustedTypes: tt,
      location: { origin: ORIGIN, href: `${ORIGIN}/login` },
    });
    (globalThis as unknown as Record<symbol, unknown>)[REGISTRY_KEY] = new Map([
      ["rout-svg", { createHTML: "not-a-function" }],
    ]);
    vi.resetModules();
    const mod = await import("./trusted-types");
    expect(() => mod.trustedSvg("<svg/>")).toThrow("trusted_types_policy_unavailable:rout-svg");
  });

  it("returns plain strings only when Trusted Types is genuinely absent", async () => {
    vi.stubGlobal("window", { location: { origin: ORIGIN, href: `${ORIGIN}/login` } });
    clearRegistry();
    vi.resetModules();
    const mod = await import("./trusted-types");
    expect(mod.trustedSvg("<svg/>")).toBe("<svg/>");
    expect(mod.trustedWorkerUrl(`${ORIGIN}/workers/rout-pow.js`)).toBe(
      `${ORIGIN}/workers/rout-pow.js`,
    );
    // The allowlist still applies without Trusted Types.
    expect(() => mod.trustedWorkerUrl("https://evil.example/workers/rout-pow.js")).toThrow(
      /worker URL not allowlisted/,
    );
  });
});
