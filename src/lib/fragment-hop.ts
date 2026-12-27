/**
 * Redirect-hop for fragment-secret pages (/sign/<id>, /w/<slug>/ask,
 * /studio/workspaces/claim).
 *
 * Why: Chrome's PerformanceNavigationTiming entry keeps the initial
 * URL — fragment included — for the life of the document, even after
 * history.replaceState strips the address bar. Any later same-origin
 * script could read the fragment secret back from
 * performance.getEntriesByType("navigation")[0].name (proven by the
 * HAR leak gate, PR #346: 1 navigation:hash hit on all 8 legs).
 *
 * How: a browser document navigation to a fragment page first gets a
 * minimal landing shim from src/server.ts — inline nonce script only,
 * zero app bundle, Referrer-Policy: no-referrer. The shim moves the
 * fragment into sessionStorage under a pathname-scoped one-shot key
 * and location.replace()s to the same URL plus ?rout-hop=1, so the
 * app document's navigation entry, history entry and Referer never
 * carry the fragment and no extra history entry is created. The
 * clean route takes the value exactly once: removeItem runs
 * immediately, the secret then lives in memory (component state)
 * only, and the hop marker is stripped from the address bar.
 *
 * The fragment itself is never sent to the server, so the server
 * cannot tell a secret link from a plain visit: every browser
 * navigation to these paths hops once. Non-navigation requests
 * (crawlers, HEAD, API clients — no Sec-Fetch document headers) get
 * the app directly, so social/SEO previews keep working; a browser
 * too old to send Sec-Fetch headers likewise gets the app and keeps
 * the old replaceState behaviour (named residual, HAR-LEAK-CHECK.md).
 */

export const FRAGMENT_HOP_PARAM = "rout-hop";
const STORAGE_PREFIX = "rout.fragment-hop.v1:";

export function fragmentHopStorageKey(pathname: string): string {
  return `${STORAGE_PREFIX}${pathname}`;
}

/** The three routes that read key material from location.hash. */
export function isFragmentHopPath(pathname: string): boolean {
  return (
    pathname === "/studio/workspaces/claim" ||
    /^\/sign\/[^/]+$/.test(pathname) ||
    /^\/w\/[^/]+\/ask$/.test(pathname)
  );
}

/**
 * True only for a real browser document navigation to a fragment
 * page that has not hopped yet. Sec-Fetch headers are the signal:
 * crawlers and API clients do not send them and must keep receiving
 * the rendered app (OG tags, canonical, JSON-LD).
 */
export function shouldServeFragmentHopShim(
  method: string,
  url: URL,
  headers: { get(name: string): string | null },
): boolean {
  if (method !== "GET") return false;
  if (!isFragmentHopPath(url.pathname)) return false;
  if (url.searchParams.get(FRAGMENT_HOP_PARAM) === "1") return false;
  const dest = headers.get("sec-fetch-dest");
  const mode = headers.get("sec-fetch-mode");
  return dest === "document" || mode === "navigate";
}

/**
 * The landing shim: one inline nonce script, no external resource,
 * no app bundle. It stashes the fragment one-shot and replaces the
 * history entry with the clean hop URL. If sessionStorage is
 * unavailable the hop still happens and the secret is lost (the
 * visitor reopens the original link) — failing open by keeping the
 * fragment in the app document is exactly what this removes.
 */
export function fragmentHopShimHtml(nonce: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(nonce)) throw new Error("fragment_hop_nonce");
  const script =
    `(function(){var h=window.location.hash;` +
    `if(h&&h.length>1){try{window.sessionStorage.setItem(` +
    `${JSON.stringify(STORAGE_PREFIX)}+window.location.pathname,h);}catch(e){}}` +
    `var u=new URL(window.location.href);u.hash="";` +
    `u.searchParams.set(${JSON.stringify(FRAGMENT_HOP_PARAM)},"1");` +
    `window.location.replace(u.toString());})();`;
  return (
    `<!doctype html><html lang="nl"><head><meta charset="utf-8">` +
    `<meta name="referrer" content="no-referrer">` +
    `<meta name="robots" content="noindex,nofollow">` +
    `<title>ROUT</title>` +
    `<script nonce="${nonce}">${script}</script></head>` +
    `<body><noscript>JavaScript is vereist om deze link te openen.</noscript></body></html>`
  );
}

export interface FragmentHopEnv {
  storage: Pick<Storage, "getItem" | "setItem" | "removeItem"> | null;
  location: { pathname: string; hash: string; href: string };
  replaceState: (url: string) => void;
}

function browserEnv(): FragmentHopEnv | null {
  if (typeof window === "undefined") return null;
  let storage: FragmentHopEnv["storage"] = null;
  try {
    storage = window.sessionStorage;
  } catch {
    storage = null;
  }
  return {
    storage,
    location: window.location,
    replaceState: (url) => window.history.replaceState(null, "", url),
  };
}

/**
 * In-memory holding pen for the auth gate: the claim page sits behind
 * _authenticated, whose layout mounts (and may redirect to sign-in)
 * before the claim component can take the secret. The layout moves
 * the one-shot value here so sessionStorage is clean even on the
 * sign-in page, and the claim component takes it from memory after
 * an in-document sign-in return. A full reload loses it — the same
 * as the fragment did before the hop.
 */
const held = new Map<string, string>();

function stripHopMarker(env: FragmentHopEnv, dropHash: boolean): void {
  let url: URL;
  try {
    url = new URL(env.location.href);
  } catch {
    return;
  }
  const hadMarker = url.searchParams.has(FRAGMENT_HOP_PARAM);
  if (!hadMarker && !dropHash) return;
  url.searchParams.delete(FRAGMENT_HOP_PARAM);
  if (dropHash) url.hash = "";
  env.replaceState(`${url.pathname}${url.search}${url.hash}`);
}

/**
 * Take the hopped fragment for this pathname exactly once. The
 * sessionStorage entry is removed immediately, before the value is
 * handed to the caller; the secret lives in memory from here on.
 * Falls back to a live location.hash for client-side navigations
 * that never went through the shim, stripping it the same way.
 */
export function takeFragmentHop(pathname?: string, env?: FragmentHopEnv): string | null {
  const e = env ?? browserEnv();
  if (!e) return null;
  const path = pathname ?? e.location.pathname;
  const fromMemory = held.get(path);
  if (fromMemory !== undefined) {
    held.delete(path);
    stripHopMarker(e, false);
    return fromMemory;
  }
  let value: string | null = null;
  if (e.storage) {
    const key = fragmentHopStorageKey(path);
    try {
      value = e.storage.getItem(key);
    } finally {
      // One-shot: remove even if the read threw or the value is
      // unusable, so the secret never lingers in sessionStorage.
      try {
        e.storage.removeItem(key);
      } catch {
        /* storage gone; nothing left to clean */
      }
    }
  }
  if (value) {
    stripHopMarker(e, false);
    return value;
  }
  if (e.location.hash.length > 1) {
    const hash = e.location.hash;
    stripHopMarker(e, true);
    return hash;
  }
  stripHopMarker(e, false);
  return null;
}

/** Move the one-shot value into memory (auth gate, see `held`). */
export function holdFragmentHop(pathname?: string, env?: FragmentHopEnv): boolean {
  const e = env ?? browserEnv();
  if (!e) return false;
  const path = pathname ?? e.location.pathname;
  if (held.has(path)) return true;
  const value = takeFragmentHop(path, e);
  if (!value) return false;
  held.set(path, value);
  return true;
}

/**
 * Explicit re-stash for a user-initiated detour (the /sign sign-in
 * button): the secret returns to sessionStorage only when the
 * visitor chooses to leave, and the clean route takes + removes it
 * on return. Never called on page load.
 */
export function stashFragmentHop(pathname: string, value: string, env?: FragmentHopEnv): void {
  const e = env ?? browserEnv();
  if (!e?.storage || !value) return;
  try {
    e.storage.setItem(fragmentHopStorageKey(pathname), value);
  } catch {
    /* detour will need the original link again */
  }
}
