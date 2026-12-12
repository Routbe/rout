/**
 * Per-request CSP nonce registry.
 *
 * src/server.ts mints one nonce per request and registers it against the
 * Request object; the nonce request-middleware in src/start.ts reads it back
 * (same Request instance) and puts it on the router as `ssr.nonce`, so every
 * SSR script tag TanStack renders carries it. The response edge reads the
 * same value for the Content-Security-Policy header. A WeakMap keeps this
 * request-scoped without AsyncLocalStorage or globals that could leak a
 * nonce across concurrent requests.
 */
const nonces = new WeakMap<Request, string>();

/** 128-bit nonce, base64url (CSP nonce grammar: base64-value). */
export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function registerRequestNonce(request: Request, nonce: string): string {
  nonces.set(request, nonce);
  return nonce;
}

export function requestNonce(request: Request): string | undefined {
  return nonces.get(request);
}

/** Existing nonce for this request, or mint and register one (dev server path). */
export function ensureRequestNonce(request: Request): string {
  return nonces.get(request) ?? registerRequestNonce(request, generateCspNonce());
}
