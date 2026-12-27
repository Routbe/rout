import { describe, expect, it } from "vitest";
import {
  fragmentHopShimHtml,
  fragmentHopStorageKey,
  holdFragmentHop,
  isFragmentHopPath,
  shouldServeFragmentHopShim,
  stashFragmentHop,
  takeFragmentHop,
  type FragmentHopEnv,
} from "./fragment-hop";

const headers = (h: Record<string, string>) => ({
  get: (name: string) => h[name.toLowerCase()] ?? null,
});
const nav = headers({ "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" });

function fakeEnv(pathname: string, search = "?rout-hop=1", hash = "") {
  const store = new Map<string, string>();
  const replaced: string[] = [];
  const env: FragmentHopEnv = {
    storage: {
      getItem: (k) => store.get(k) ?? null,
      setItem: (k, v) => void store.set(k, v),
      removeItem: (k) => void store.delete(k),
    },
    location: { pathname, hash, href: `https://rout.be${pathname}${search}${hash}` },
    replaceState: (url) => void replaced.push(url),
  };
  return { env, store, replaced };
}

describe("fragment hop paths", () => {
  it("matches exactly the three fragment-secret routes", () => {
    expect(isFragmentHopPath("/sign/00000000-0000-4000-8000-000000000000")).toBe(true);
    expect(isFragmentHopPath("/w/har-leak-probe/ask")).toBe(true);
    expect(isFragmentHopPath("/studio/workspaces/claim")).toBe(true);
    expect(isFragmentHopPath("/sign")).toBe(false);
    expect(isFragmentHopPath("/sign/a/b")).toBe(false);
    expect(isFragmentHopPath("/w/slug")).toBe(false);
    expect(isFragmentHopPath("/studio/workspaces")).toBe(false);
    expect(isFragmentHopPath("/")).toBe(false);
  });
});

describe("shim decision", () => {
  const url = (p: string) => new URL(`https://rout.be${p}`);
  it("serves the shim on a browser document navigation", () => {
    expect(shouldServeFragmentHopShim("GET", url("/sign/abc"), nav)).toBe(true);
    expect(shouldServeFragmentHopShim("GET", url("/w/slug/ask"), nav)).toBe(true);
    expect(shouldServeFragmentHopShim("GET", url("/studio/workspaces/claim"), nav)).toBe(true);
  });
  it("never hops twice, never on HEAD, never for crawlers or other paths", () => {
    expect(shouldServeFragmentHopShim("GET", url("/sign/abc?rout-hop=1"), nav)).toBe(false);
    expect(shouldServeFragmentHopShim("HEAD", url("/sign/abc"), nav)).toBe(false);
    expect(shouldServeFragmentHopShim("POST", url("/sign/abc"), nav)).toBe(false);
    // No Sec-Fetch headers: crawler/API client keeps the rendered app.
    expect(shouldServeFragmentHopShim("GET", url("/w/slug/ask"), headers({}))).toBe(false);
    expect(shouldServeFragmentHopShim("GET", url("/"), nav)).toBe(false);
    expect(
      shouldServeFragmentHopShim("GET", url("/sign/abc"), headers({ "sec-fetch-dest": "empty" })),
    ).toBe(false);
  });
});

describe("shim document", () => {
  it("is a minimal no-bundle landing: inline nonce script, replace, no-referrer", () => {
    const html = fragmentHopShimHtml("abc123_-XYZ");
    expect(html).toContain('name="referrer" content="no-referrer"');
    expect(html).toContain('<script nonce="abc123_-XYZ">');
    expect(html).toContain("window.location.replace(");
    expect(html).toContain("sessionStorage.setItem(");
    expect(html).toContain("rout.fragment-hop.v1:");
    expect(html).toContain('"rout-hop"');
    // Zero app bundle: no external script, style or asset reference.
    expect(html).not.toContain("src=");
    expect(html).not.toContain("/assets/");
    expect(html).not.toContain("<link");
    expect(html.length).toBeLessThan(1200);
  });
  it("refuses a malformed nonce instead of emitting an unnonced script", () => {
    expect(() => fragmentHopShimHtml('x"><script>')).toThrow();
    expect(() => fragmentHopShimHtml("")).toThrow();
  });
});

describe("one-shot take on the clean route", () => {
  it("removes the sessionStorage entry immediately and strips the hop marker", () => {
    const path = "/sign/take-once";
    const { env, store, replaced } = fakeEnv(path);
    store.set(fragmentHopStorageKey(path), "#k=secret");
    expect(takeFragmentHop(path, env)).toBe("#k=secret");
    expect(store.size).toBe(0);
    expect(replaced).toEqual([path]);
    // One-shot: a second take finds nothing.
    expect(takeFragmentHop(path, env)).toBeNull();
  });
  it("keeps other query parameters while stripping only the marker", () => {
    const path = "/w/slug/ask";
    const { env, replaced } = fakeEnv(path, "?rout-hop=1&x=2");
    expect(takeFragmentHop(path, env)).toBeNull();
    expect(replaced).toEqual([`${path}?x=2`]);
  });
  it("falls back to a live hash (client-side navigation) and strips it", () => {
    const path = "/studio/workspaces/claim";
    const { env, replaced } = fakeEnv(path, "", "#rvh1_abc");
    expect(takeFragmentHop(path, env)).toBe("#rvh1_abc");
    expect(replaced).toEqual([path]);
  });
  it("hold moves the value to memory so the auth gate leaves storage clean", () => {
    const path = "/studio/workspaces/claim";
    const { env, store } = fakeEnv(path);
    store.set(fragmentHopStorageKey(path), "#rvh1_held");
    expect(holdFragmentHop(path, env)).toBe(true);
    expect(store.size).toBe(0);
    expect(takeFragmentHop(path, env)).toBe("#rvh1_held");
    expect(takeFragmentHop(path, env)).toBeNull();
  });
  it("stash is explicit-only and round-trips through take", () => {
    const path = "/sign/detour";
    const { env, store } = fakeEnv(path, "");
    stashFragmentHop(path, "#k=detour", env);
    expect(store.get(fragmentHopStorageKey(path))).toBe("#k=detour");
    expect(takeFragmentHop(path, env)).toBe("#k=detour");
    expect(store.size).toBe(0);
  });
});
