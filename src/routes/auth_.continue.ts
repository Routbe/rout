import { createFileRoute } from "@tanstack/react-router";
import {
  postAuthDestination,
  NEXT_COOKIE,
  SIGN_IN_PATH,
  TOUR_DRAFT_COOKIE,
  cleanAuthError,
  safeNextPath,
} from "@/lib/auth/post-auth";
import { appMode } from "@/shared/lib/app-mode";

function readCookie(header: string | null, name: string): string | null {
  for (const part of (header ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=") || null;
  }
  return null;
}

function seeOther(location: string, cookies: string[] = []) {
  const headers = new Headers({ Location: location, "Cache-Control": "no-store" });
  for (const c of cookies) headers.append("Set-Cookie", c);
  return new Response(null, { status: 303, headers });
}

const clearNext = `${NEXT_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`;
const clearDraft = `${TOUR_DRAFT_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`;

/**
 * Single landing point after every sign-in (OAuth, magic link, password,
 * Bluesky, Mastodon). Resolves the session server-side and answers with one
 * 303 to a clean destination — no tokens or flags ever reach the final URL.
 */
export async function handlePostAuth(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const error = url.searchParams.get("error");
  if (error) {
    console.warn("[auth] post-auth error", { error });
    return seeOther(`${SIGN_IN_PATH}?error=${cleanAuthError(error)}`, [clearNext]);
  }

  const { currentUser } = await import("@/lib/auth/session.server");
  const user = await currentUser().catch((err) => {
    console.error("[auth] post-auth session lookup failed", err);
    return null;
  });
  if (!user) return seeOther(`${SIGN_IN_PATH}?error=session_missing`, [clearNext]);

  const cookieHeader = request.headers.get("cookie");
  const draftToken = readCookie(cookieHeader, TOUR_DRAFT_COOKIE) ?? readCookie(cookieHeader, "rout_tour_draft");
  let next = safeNextPath(readCookie(cookieHeader, NEXT_COOKIE) ?? readCookie(cookieHeader, "rout_next")) ?? null;
  const mode = appMode();

  // A pending tour draft is applied straight to a new account; existing members keep their profile.
  // The draft is found by this browser's own HttpOnly cookie, or, when the sign-in link was opened
  // in another browser, by the single-use nonce inside exactly that link, bound to the signed-in
  // e-mail address. Never by e-mail alone. Each copy is deleted before it is used (no replay).
  if (mode !== "admin") {
    let result: "applied" | "handle_taken" | "skipped" | "none" = "none";
    try {
      const { takeTourDraftByToken, takeTourDraftForLink, upsertTourDraft, deleteTourDraft } = await import("@/lib/tour-draft.server");
      const { TOUR_LINK_PARAM } = await import("@/lib/tour-draft-link");
      const token = draftToken ? decodeURIComponent(draftToken) : null;
      const email = user.email?.trim().toLowerCase() ?? "";
      const nonce = url.searchParams.get(TOUR_LINK_PARAM) ?? "";
      const byCookie = token ? await takeTourDraftByToken(token) : null;
      const byLink = nonce && email ? await takeTourDraftForLink(email, nonce) : null;
      const draft = byCookie ?? byLink;
      if (draft) {
        const { applyTourDraftToUser } = await import("@/lib/tour-draft-apply.server");
        // A copy that arrived through a link opened in another browser may only fill an
        // account created in the last half hour.
        result = await applyTourDraftToUser(user.id, draft, undefined, { recentOnly: !byCookie });
        // Keep a copy for the signed-in member only while they still have to pick a name.
        if (result === "handle_taken" && email) await upsertTourDraft(email, draft);
        else if (email) await deleteTourDraft(email);
      }
    } catch (err) {
      result = draftToken ? "handle_taken" : "none";
      console.error("[auth] post-auth draft apply failed", { kind: err instanceof Error ? err.name : "Error" });
    }
    if (result === "handle_taken") next = "/claim";
    else if (result === "applied") next = "/studio";
  }

  const response = seeOther(postAuthDestination(mode, next), draftToken ? [clearNext, clearDraft] : [clearNext]);
  // Native DBSC (CEILING-6): advertise registration on the post-login landing
  // when enforcement is on. The challenge is a signed enrolment token bound to
  // this member/session; browsers without DBSC ignore the header and use the
  // WebCrypto fallback. Failure here must never break sign-in.
  try {
    const { deviceBindingEnforced, deviceRequestContext, mintDbscEnrollChallenge } =
      await import("@/lib/auth/device-binding.server");
    if (deviceBindingEnforced()) {
      const ctx = await deviceRequestContext(request);
      if (ctx) {
        const { dbscRegistrationHeader, enrollmentAuthorized } = await import("@/lib/auth/device-binding");
        const nowSec = Math.floor(Date.now() / 1000);
        if (enrollmentAuthorized({ sessionCreatedAtSec: ctx.sessionCreatedAtSec, stepUpVerifiedAtSec: ctx.stepUpVerifiedAtSec, nowSec })) {
          const challenge = await mintDbscEnrollChallenge({ userId: ctx.userId, sessionBinding: ctx.sessionBinding, nowSec });
          response.headers.set("secure-session-registration", dbscRegistrationHeader(challenge));
        }
      }
    }
  } catch {
    /* DBSC advertisement is additive; sign-in continues without it */
  }
  return response;
}

export const Route = createFileRoute("/auth_/continue")({
  server: {
    handlers: {
      GET: ({ request }) => handlePostAuth(request),
    },
  },
});
