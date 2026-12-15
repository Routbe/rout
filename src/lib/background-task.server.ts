import { currentRequest } from "@/lib/request-context";

type BackgroundRequest = Request & {
  waitUntil?: (task: Promise<unknown>) => void;
  runtime?: { cloudflare?: { context: { waitUntil(task: Promise<unknown>): void } } };
};

type WaitUntil = (task: Promise<unknown>) => void;

/** The current request's waitUntil, never a shared/global Worker context. */
function waitUntilOf(): WaitUntil | null {
  try {
    const request = currentRequest() as BackgroundRequest;
    if (request.waitUntil) return request.waitUntil.bind(request);
    const context = request.runtime?.cloudflare?.context;
    if (context) return context.waitUntil.bind(context);
  } catch { /* no active request */ }
  try {
    const context = (globalThis as Record<symbol, unknown>)[Symbol.for("@vercel/request-context")] as
      { get?: () => { waitUntil?: (task: Promise<unknown>) => void } } | undefined;
    const current = context?.get?.();
    if (current?.waitUntil) return current.waitUntil.bind(current);
  } catch { /* no managed execution context */ }
  return null;
}

/** Register against the current request, never a shared/global Worker context. */
export function registerBackgroundTask(task: Promise<unknown>): boolean {
  const waitUntil = waitUntilOf();
  if (!waitUntil) return false;
  waitUntil(task);
  return true;
}

/**
 * Run work after the response when the platform can keep it alive, so
 * the response time cannot reveal whether the work happened at all
 * (sign-in mail for an eligible vs an ineligible address). Without
 * lifetime support the task is awaited instead of abandoned; failures
 * are logged, never thrown into the already-answered request.
 */
export async function runDeferred(task: () => Promise<unknown>): Promise<void> {
  const waitUntil = waitUntilOf();
  if (!waitUntil) {
    await task();
    return;
  }
  waitUntil(
    Promise.resolve()
      .then(task)
      .catch((e) => console.warn("[background] deferred task failed", e instanceof Error ? e.message : e)),
  );
}