/** JARM signing + redirect construction (see jarm.ts). */
import { buildJarmClaims, isJarmMode } from "./jarm";
import { redirectWith } from "./authorize-redirect";

/**
 * Builds the authorization redirect for plain query mode or JARM.
 * In JARM the only parameter added to the redirect URI is `response`
 * (the signed JWT); code/error/state/iss live inside it.
 */
export async function authorizationRedirect(input: {
  redirectUri: string;
  state: string | null | undefined;
  params: Record<string, string>;
  responseMode: string | null | undefined;
  clientId: string;
}): Promise<string> {
  if (!isJarmMode(input.responseMode)) {
    return redirectWith(input.redirectUri, input.state, input.params);
  }
  const { issuer, signJwt } = await import("./provider.server");
  const claims = buildJarmClaims({
    issuer: issuer(),
    clientId: input.clientId,
    params: input.params,
    state: input.state,
    nowSeconds: Math.floor(Date.now() / 1000),
  });
  const jwt = await signJwt(claims, "oauth-authz-resp+jwt");
  const target = new URL(input.redirectUri);
  target.searchParams.set("response", jwt);
  return target.toString();
}
