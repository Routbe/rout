/**
 * Double opt-in confirmation endpoint logic (audit H2).
 *
 * GET never mutates: mail scanners and link prefetchers open URLs, so the
 * GET only renders a confirmation page with a POST form. The token is
 * consumed exclusively by POST, atomically and single-use, in
 * confirmForwardingToken. Responses never echo the destination address.
 */

// The one stylesheet is pinned by hash; no style attributes anywhere,
// matching the app-wide style-src-attr 'none' (BROWSER-HARDENING.md).
const PAGE_CSS =
  "body{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;line-height:1.5}button{padding:.6rem 1.2rem;border-radius:999px;border:0;background:#111;color:#fff;cursor:pointer}";

const HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  "content-security-policy":
    "default-src 'none'; style-src-elem 'sha256-ukoMn/fwQBKpv9auA4oZsPTkvx5rlkMq4ll1T2CXeUg='; style-src-attr 'none'; form-action 'self'; base-uri 'none'",
  "x-content-type-options": "nosniff",
} as const;

function page(title: string, body: string, status = 200): Response {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>${PAGE_CSS}</style></head><body>${body}</body></html>`,
    { status, headers: HEADERS },
  );
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** GET: confirmation page only — no state change, prefetch-safe. */
export function confirmForwardGet(request: Request): Response {
  const token = new URL(request.url).searchParams.get("token") ?? "";
  if (token.length < 20 || token.length > 512) {
    return page("Invalid link", "<h1>Invalid confirmation link</h1><p>This link is not valid. Request a new confirmation e-mail from your ROUT settings.</p>", 400);
  }
  return page(
    "Confirm forwarding address",
    `<h1>Confirm forwarding address</h1>
<p>Confirm that this inbox should receive mail from your ROUT alias. Nothing changes until you press the button.</p>
<form method="post" action="/api/public/email/confirm-forward">
<input type="hidden" name="token" value="${escapeHtml(token)}">
<button type="submit">Confirm this address</button>
</form>
<p>If you did not request this, close this page — no change will be made.</p>`,
  );
}

export type ConfirmFn = (token: string) => Promise<{ ok: boolean; reason?: string }>;

/** POST: the only path that consumes the token. */
export async function confirmForwardPost(
  request: Request,
  confirm?: ConfirmFn,
): Promise<Response> {
  let token = "";
  try {
    const form = await request.formData();
    token = String(form.get("token") ?? "");
  } catch {
    token = "";
  }
  if (token.length < 20 || token.length > 512) {
    return page("Invalid link", "<h1>Invalid confirmation link</h1><p>This link is not valid or has already been used.</p>", 400);
  }
  const run =
    confirm ??
    (async (value: string) => {
      const { confirmForwardingToken } = await import("./forwarding.server");
      return confirmForwardingToken(value);
    });
  const result = await run(token);
  if (!result.ok) {
    return page(
      "Link expired or already used",
      "<h1>This link no longer works</h1><p>It may have expired or already been used. Request a new confirmation e-mail from your ROUT settings.</p>",
      400,
    );
  }
  return page(
    "Forwarding confirmed",
    "<h1>Forwarding confirmed</h1><p>This inbox will now receive mail from your ROUT alias. You can close this page.</p>",
  );
}
