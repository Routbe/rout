import { createFileRoute } from "@tanstack/react-router";

/**
 * Own zero-leak Reporting-Endpoints target for CSP/COEP violations.
 * No cookies read, nothing stored: one sanitized log line per report
 * (directive + blocked origin + document path only, src/lib/browser-reports.ts).
 */
const MAX_BODY_BYTES = 64 * 1024;

export const Route = createFileRoute("/api_/public/reports")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const length = Number(request.headers.get("content-length") ?? "0");
        if (length > MAX_BODY_BYTES) return new Response(null, { status: 413 });
        const text = await request.text().catch(() => "");
        if (text.length > MAX_BODY_BYTES) return new Response(null, { status: 413 });
        try {
          const { summarizeBrowserReports } = await import("@/lib/browser-reports");
          for (const summary of summarizeBrowserReports(JSON.parse(text) as unknown)) {
            console.warn("[browser-report]", JSON.stringify(summary));
          }
        } catch {
          // Malformed reports are dropped silently; never an oracle.
        }
        return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
      },
    },
  },
});
