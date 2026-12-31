import { createFileRoute } from "@tanstack/react-router";

/**
 * Lichtgewicht beschikbaarheidscheck voor handles.
 *
 * Geeft uitsluitend `available` + reden terug — nooit wie de handle bezit, dus
 * er lekt geen enkel profielgegeven. Wordt debounced (300 ms) aangeroepen door
 * het handle-veld in de profielinstellingen.
 */
export const Route = createFileRoute("/api_/profiles/check-handle")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        // Lookup answers are bucket-padded and held to a timing class so
        // free/taken/invalid/error are size- and time-indistinguishable
        // within a class (src/lib/security/side-channel.ts).
        const started = performance.now();
        const { paddedJsonResponse, shapeJsonResponse } = await import("@/lib/security/side-channel");
        const answer = async (body: unknown, status = 200) =>
          shapeJsonResponse(paddedJsonResponse(body, { status }), started);
        const { guardRequest } = await import("@/lib/api-guard.server");
        const limited = guardRequest(request, "check-handle", 60, 60000);
        if (limited) return shapeJsonResponse(limited, started);

        const url = new URL(request.url);
        const raw = (url.searchParams.get("handle") ?? "").slice(0, 64);

        const { normalizeHandleForStorage } = await import("@/shared/lib/handle-rules");
        const handle = normalizeHandleForStorage(raw);
        if (!handle) {
          return answer({ handle: "", available: false, reason: "invalid" });
        }

        // Eigen handle mag "vrij" heten voor de ingelogde eigenaar.
        const { currentUser } = await import("@/lib/auth/session.server");
        const user = await currentUser().catch(() => null);

        try {
          const { isHandleFree } = await import("@/lib/studio-profile.server");
          const result = await isHandleFree(handle, user?.id ?? null);
          return answer({ handle, available: result.ok, reason: result.reason });
        } catch (error) {
          console.error("[profiles:check-handle]", error);
          return answer({ handle, available: false, reason: "error" }, 502);
        }
      },
    },
  },
});
