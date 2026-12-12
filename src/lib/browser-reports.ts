/**
 * Zero-leak browser violation reports (CSP / COEP report-only).
 *
 * Browsers POST application/reports+json (Reporting API) or the legacy
 * application/csp-report shape. We keep only the minimum needed to fix the
 * policy: report type, violated directive, blocked origin (never the full
 * URL), and the document path without query or fragment. No IP, no
 * user-agent, no cookies, no referrer, nothing stored — one structured log
 * line per report, capped in count and size by the route.
 */

export interface BrowserReportSummary {
  type: string;
  directive: string | null;
  blockedOrigin: string | null;
  documentPath: string | null;
  disposition: string | null;
}

const MAX_FIELD = 200;

function clean(value: unknown): string | null {
  return typeof value === "string" && value ? value.slice(0, MAX_FIELD) : null;
}

/** Origin only for blocked URLs; scheme keywords (inline/eval/data/blob) pass through. */
export function blockedOriginOf(blocked: unknown): string | null {
  const value = clean(blocked);
  if (!value) return null;
  if (/^(inline|eval|data|blob|wasm-eval|trusted-types-sink|trusted-types-policy)$/.test(value))
    return value;
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

/** Path only: query strings and fragments can carry tokens and handles. */
export function documentPathOf(documentUrl: unknown): string | null {
  const value = clean(documentUrl);
  if (!value) return null;
  try {
    return new URL(value).pathname.slice(0, MAX_FIELD);
  } catch {
    return null;
  }
}

export function summarizeBrowserReports(payload: unknown, maxReports = 20): BrowserReportSummary[] {
  const out: BrowserReportSummary[] = [];
  const push = (type: string, body: Record<string, unknown>) => {
    if (out.length >= maxReports) return;
    out.push({
      type: clean(type) ?? "unknown",
      directive: clean(
        body["effectiveDirective"] ?? body["violated-directive"] ?? body["effective-directive"],
      ),
      blockedOrigin: blockedOriginOf(body["blockedURL"] ?? body["blocked-uri"]),
      documentPath: documentPathOf(body["documentURL"] ?? body["document-uri"]),
      disposition: clean(body["disposition"]),
    });
  };
  if (Array.isArray(payload)) {
    for (const item of payload) {
      if (item && typeof item === "object") {
        const record = item as Record<string, unknown>;
        const body = (record["body"] ?? {}) as Record<string, unknown>;
        push(typeof record["type"] === "string" ? record["type"] : "unknown", body);
      }
    }
  } else if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    const legacy = record["csp-report"];
    if (legacy && typeof legacy === "object")
      push("csp-violation", legacy as Record<string, unknown>);
  }
  return out;
}
