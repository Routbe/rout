const COOKIE_NAME = "__Host-rout_mastodon_oauth";
const VALUE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function mastodonBrowserBindingCookie(value: string): string {
  if (!VALUE.test(value)) throw new Error("invalid_browser_binding");
  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=600`;
}

export function clearMastodonBrowserBindingCookie(): string {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`;
}

export function mastodonBrowserBindingFromRequest(request: Request): string {
  const cookies = request.headers.get("cookie") ?? "";
  const match = new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`).exec(cookies);
  return match?.[1] ?? "";
}

export function mastodonBrowserBindingMatches(expected: string, actual: string): boolean {
  return VALUE.test(expected) && VALUE.test(actual) && expected === actual;
}
