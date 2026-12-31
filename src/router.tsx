import { ensureZodJitless } from "@/lib/zod-jitless";
import { QueryClient } from "@tanstack/react-query";
import { createRouter } from "@tanstack/react-router";
import { getGlobalStartContext } from "@tanstack/react-start";
import { routeTree } from "./routeTree.gen";
import { preloadDoc } from "@/components/mdx/doc-modules";
// Hexagonal composition root (client ports): registered before any admin screen renders.
import "@/lib/composition/admin-ports-browser";

// Before any route module parses a schema: Zod JIT would call
// `new Function(...)`, a TrustedScript sink. See src/lib/zod-jitless.ts.
ensureZodJitless();

/** Per-request CSP nonce from the nonce middleware (server only). */
function serverCspNonce(): string | undefined {
  try {
    return (getGlobalStartContext() as { nonce?: string } | undefined)?.nonce;
  } catch {
    return undefined;
  }
}

export const getRouter = () => {
  const queryClient = new QueryClient();

  const router = createRouter({
    routeTree,
    context: { queryClient },
    ssr: { nonce: serverCspNonce() },
    scrollRestoration: true,
    defaultPreloadStaleTime: 0,
    // Before hydration: load the server-rendered doc page's module so its HTML hydrates in place.
    hydrate: async () => {
      await preloadDoc(window.location.pathname, document.documentElement.lang || "en");
    },
  });

  return router;
};
