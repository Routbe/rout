import { oidcIssuer } from "./native-endpoints";

/**
 * Builds the redirect back to a (trusted) app redirect URI.
 *
 * RFC 9207: every authorization response — success and error alike —
 * carries `iss` with the issuer identifier, so the client can detect
 * mix-up attacks before it trusts `code` or `error`. This helper is the
 * single choke point for authorization redirects; forcing `iss` here
 * (overwriting any caller-supplied value) means a new error path cannot
 * silently omit it. `state` is echoed whenever the client sent one.
 */
export function redirectWith(
  redirectUri: string,
  state: string | null | undefined,
  params: Record<string, string>,
) {
  const target = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) target.searchParams.set(k, v);
  target.searchParams.set("iss", oidcIssuer());
  if (state) target.searchParams.set("state", state);
  return target.toString();
}

/** Standard OIDC error redirect (RFC 6749 §4.1.2.1, with RFC 9207 `iss`). */
export function errorRedirect(
  redirectUri: string,
  state: string | null | undefined,
  error: string,
  description: string,
) {
  return redirectWith(redirectUri, state, { error, error_description: description });
}
