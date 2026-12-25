/**
 * Gateway decision for `POST /api/auth/magic-link/verify`.
 *
 * Extracted from the route so the whole redemption gate — same-origin
 * proof, browser binding, code-proof assertion, refusal shape — is
 * exercised as one integrated unit in tests, instead of each piece
 * passing alone while the wiring between them is unproven (the
 * cross-device path in particular: code typed on a device without
 * the binding cookie must redeem on the proof alone).
 *
 * A refusal here means Better Auth never sees the request, so the
 * one-time token is not consumed and the member's own click (or code)
 * still works.
 */
import {
  mlBindingNoncesFromRequest,
  verifyMlBinding,
  verifyMlCodeProof,
} from "./magic-link-binding.server";
import {
  magicLinkRedeemRequest,
  magicLinkRefusalResponse,
  type MagicLinkRedeem,
} from "./magic-link-confirm";

export type MagicLinkGatewayDecision =
  | { ok: true; redeem: MagicLinkRedeem }
  | { ok: false; response: Response };

export async function authorizeMagicLinkRedeem(
  request: Request,
  secret: string | null | undefined,
  nowSec: number,
): Promise<MagicLinkGatewayDecision> {
  const redeem = await magicLinkRedeemRequest(request);
  if (!redeem) {
    return {
      ok: false,
      response: magicLinkRefusalResponse(
        request,
        "magic_link_confirm_required",
        "Bevestig het inloggen via de link in je e-mail.",
      ),
    };
  }
  // Browser binding: the POST must prove it comes from the browser
  // that requested the link (an ml_binding nonce matching the tag in
  // the mailed URL) or carry the code-proof assertion minted when the
  // member typed the code on another device. Neither means scanner
  // detonation or a forwarded link. No-bind links (issued before this
  // deploy, or outside the gateway) are refused the same way —
  // stripping the tag must not downgrade the check; the code in that
  // mail remains redeemable. No resolved secret fails closed too.
  const bound = secret
    ? verifyMlBinding(secret, redeem.token, mlBindingNoncesFromRequest(request), redeem.bind) ||
      verifyMlCodeProof(secret, redeem.token, redeem.proof, nowSec)
    : false;
  if (!bound) {
    return {
      ok: false,
      response: magicLinkRefusalResponse(
        request,
        "magic_link_binding_required",
        "Open deze link in dezelfde browser als waarin je hem aanvroeg, of gebruik de code uit de e-mail.",
      ),
    };
  }
  return { ok: true, redeem };
}
