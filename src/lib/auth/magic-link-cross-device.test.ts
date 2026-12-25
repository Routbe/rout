// @vitest-environment node
/**
 * Integrated cross-device proof for the magic-link gate.
 *
 * The pieces (binding tag, confirmation page, code proof) each had
 * unit tests, and the boot e2e redeemed the code in the same browser
 * that requested the link — where the binding cookie alone would
 * have carried the POST even if the code-proof path were broken.
 * This test wires the real modules together the way production
 * does, with the cookie present only where production has it:
 *
 *   desktop requests link (gateway rotation + issuance tagging)
 *   → scanner GET + HEAD on the mailed URL (inert, nothing consumed)
 *   → phone opens the link and clicks (no cookie: readable 403 page,
 *     token NOT forwarded, so not consumed)
 *   → phone types the code (proof minted as redeemLoginCode does
 *     after its single-use DB redeem; client form built by
 *     submitMagicLinkConfirm)
 *   → gateway authorizes on the proof alone and hands Better Auth a
 *     GET with bind/proof stripped.
 *
 * The database redeem and Better Auth's token consumption are the
 * boundaries: everything between them is the real code.
 */
import { describe, expect, it } from "vitest";
import {
  bindMagicLinkUrl,
  mintMlCodeProof,
  mlBindingNonceFromRequest,
  newMlBindingNonce,
  rotateMlBinding,
} from "./magic-link-binding.server";
import { magicLinkConfirmResponse, submitMagicLinkConfirm } from "./magic-link-confirm";
import { authorizeMagicLinkRedeem } from "./magic-link-gateway.server";

const SECRET = "test-secret-that-is-long-enough-for-hmac";
const TOKEN = "AbC123xYz-_.~tokenValue0123456789";
const NOW = 1_800_000_000;
const ISSUED = `https://rout.be/api/auth/magic-link/verify?token=${TOKEN}&callbackURL=%2Fauth%2Fcontinue&errorCallbackURL=%2Fauth%2Fsign-in%3Ferror%3Dlink_expired`;

/** Desktop initiation exactly as the gateway + sendMagicLink do it. */
async function requestLinkOnDesktop() {
  const initiation = new Request("https://rout.be/api/auth/sign-in/magic-link", {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://rout.be" },
    body: JSON.stringify({ email: "member@example.be" }),
  });
  const rotated = await rotateMlBinding(initiation, newMlBindingNonce());
  const mailed = bindMagicLinkUrl(
    SECRET,
    ISSUED,
    mlBindingNonceFromRequest(rotated.request),
  );
  return { mailed, desktopCookie: rotated.setCookie.split(";")[0]! };
}

function confirmPost(mailed: string, headers: Record<string, string>): Request {
  const fields = new URL(mailed).searchParams;
  return new Request("https://rout.be/api/auth/magic-link/verify", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: "https://rout.be",
      accept: "text/html,application/xhtml+xml",
      "accept-language": "en",
      ...headers,
    },
    body: fields.toString(),
  });
}

describe("cross-device magic link (desktop request, phone redeem)", () => {
  it("scanner GET/HEAD, phone click refusal, then code-proof redeem", async () => {
    const { mailed, desktopCookie } = await requestLinkOnDesktop();
    expect(new URL(mailed).searchParams.get("bind")).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // Scanner detonation attempts first: GET renders, HEAD is inert.
    for (const method of ["GET", "HEAD"] as const) {
      const res = magicLinkConfirmResponse(new Request(mailed, { method }));
      expect(res.status).toBe(200);
      expect(res.headers.get("set-cookie")).toBeNull();
      expect(res.headers.get("location")).toBeNull();
    }

    // Phone click: same-origin form POST, but no ml_binding cookie.
    // Refused with a readable page; authorizeMagicLinkRedeem not
    // returning ok is the proof Better Auth never sees (and never
    // consumes) the token.
    const phoneClick = await authorizeMagicLinkRedeem(confirmPost(mailed, {}), SECRET, NOW);
    expect(phoneClick.ok).toBe(false);
    if (!phoneClick.ok) {
      expect(phoneClick.response.status).toBe(403);
      expect(phoneClick.response.headers.get("content-type")).toContain("text/html");
      const html = await phoneClick.response.text();
      expect(html).toContain("different browser");
      expect(html).not.toContain("magic_link_binding_required");
    }

    // Desktop click with the cookie still works after the phone
    // refusal — the token survived it.
    const desktopClick = await authorizeMagicLinkRedeem(
      confirmPost(mailed, { cookie: desktopCookie }),
      SECRET,
      NOW,
    );
    expect(desktopClick.ok).toBe(true);

    // Cross-device code path: proof minted after the code's DB
    // redeem, client form built by the real submit helper, posted
    // from the phone (still no cookie).
    const proof = mintMlCodeProof(SECRET, TOKEN, NOW);
    let posted: Record<string, string> | null = null;
    const doc = {
      location: { href: "https://rout.be/auth/sign-in" },
      createElement: (tag: string) => {
        const el: Record<string, unknown> = { tag, children: [] as unknown[] };
        el.appendChild = (child: unknown) => (el.children as unknown[]).push(child);
        el.submit = () => {
          posted = {};
          for (const child of el.children as { name: string; value: string }[]) {
            posted[child.name] = child.value;
          }
        };
        return el;
      },
      body: { appendChild: () => undefined },
    } as unknown as Document;
    expect(submitMagicLinkConfirm(mailed, proof, doc)).toBe(true);
    expect(posted).not.toBeNull();

    const phoneCodePost = new Request("https://rout.be/api/auth/magic-link/verify", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: "https://rout.be",
        accept: "text/html",
      },
      body: new URLSearchParams(posted!).toString(),
    });
    const redeemed = await authorizeMagicLinkRedeem(phoneCodePost, SECRET, NOW + 30);
    expect(redeemed.ok).toBe(true);
    if (redeemed.ok) {
      // Better Auth receives exactly its own GET: gateway fields gone.
      expect(redeemed.redeem.request.method).toBe("GET");
      const url = new URL(redeemed.redeem.request.url);
      expect(url.searchParams.get("token")).toBe(TOKEN);
      expect(url.searchParams.get("callbackURL")).toBe("/auth/continue");
      expect(url.searchParams.get("bind")).toBeNull();
      expect(url.searchParams.get("proof")).toBeNull();
      expect(redeemed.redeem.request.headers.get("cookie")).toBeNull();
    }
  });

  it("an expired or transplanted proof does not redeem on the phone", async () => {
    const { mailed } = await requestLinkOnDesktop();
    const fields = new URL(mailed).searchParams;
    const attempt = (proof: string, now: number) => {
      const body = new URLSearchParams(fields);
      body.set("proof", proof);
      return authorizeMagicLinkRedeem(
        new Request("https://rout.be/api/auth/magic-link/verify", {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            origin: "https://rout.be",
            accept: "application/json",
          },
          body: body.toString(),
        }),
        SECRET,
        now,
      );
    };
    expect((await attempt(mintMlCodeProof(SECRET, TOKEN, NOW), NOW + 121)).ok).toBe(false);
    expect(
      (await attempt(mintMlCodeProof(SECRET, "other-token-value-0123456789", NOW), NOW + 10)).ok,
    ).toBe(false);
    // No secret resolved on the server: fail closed, never wave through.
    const noSecret = await authorizeMagicLinkRedeem(confirmPost(mailed, {}), null, NOW);
    expect(noSecret.ok).toBe(false);
  });

  it("a second request (even one that sends no mail) does not orphan the first link", async () => {
    const { mailed, desktopCookie } = await requestLinkOnDesktop();
    // Member impatiently requests again; this rotation is what used
    // to orphan the first mailed link.
    const again = await rotateMlBinding(
      new Request("https://rout.be/api/auth/sign-in/magic-link", {
        method: "POST",
        headers: { cookie: desktopCookie },
        body: "{}",
      }),
      newMlBindingNonce(),
    );
    const click = await authorizeMagicLinkRedeem(
      confirmPost(mailed, { cookie: again.setCookie.split(";")[0]! }),
      SECRET,
      NOW,
    );
    expect(click.ok).toBe(true);
  });
});
