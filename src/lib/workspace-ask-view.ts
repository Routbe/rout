/** Pure rules for the public /w/<slug>/ask page; no crypto, no network. */
export const WS_ASK_MAX_LENGTH = 2000;

const TOKEN_RE = /(?:^|&)token=([A-Za-z0-9_-]{43})(?:&|$)/;

/** The visitor's reply token from the URL fragment (never sent to the server), or null. */
export function wsAskTokenFromHash(hash: string): string | null {
  return TOKEN_RE.exec(hash.replace(/^#/, ""))?.[1] ?? null;
}

/** Translation key for a question that has no private answer to show (yet). */
export function wsAskStatusKey(status: string): "wsAsk.status.open" | "wsAsk.status.declined" | "wsAsk.status.published" {
  if (status === "declined") return "wsAsk.status.declined";
  if (status === "published") return "wsAsk.status.published";
  return "wsAsk.status.open";
}

/** Translation key for a refused submission; unknown reasons never leak through. */
export function wsAskSendErrorKey(reason: string): "wsAsk.error.rate_limited" | "wsAsk.error.send" {
  return reason === "rate_limited" ? "wsAsk.error.rate_limited" : "wsAsk.error.send";
}

/** Only a non-empty question within the length limit may be sealed. */
export function wsAskCanSend(text: string): boolean {
  const t = text.trim();
  return t.length > 0 && t.length <= WS_ASK_MAX_LENGTH;
}
