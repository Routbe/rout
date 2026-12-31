/**
 * Session context-binding enforcement (S1) in the bridge: every request
 * that resolves a member through currentUser() is classified against the
 * anchor recorded for that session (db/0331, session-binding.ts).
 *
 * Only runs with ROUT_SESSION_HARDENING=1, which is switched on after
 * db/0331 is applied; with the flag on, any failure here denies the
 * session (fail closed) instead of silently skipping the check.
 */
import { classifyDrift, ipPrefix, userAgentFamily, type DriftVerdict } from "./session-binding";
import { sessionHardeningEnabled } from "./session-token-adapter";

export type BoundSession = {
  id: string;
  /** Context Better Auth recorded at creation; the first anchor. */
  ipAddress: string | null;
  userAgent: string | null;
};

type BindingRow = {
  anchor_ip_hash: string | null;
  anchor_ua_family: string | null;
  drift_state: string | null;
  notified_at: string | Date | null;
  absolute_expires_at: string | Date | null;
};

async function prefixHash(ip: string | null): Promise<string | null> {
  const prefix = ipPrefix(ip);
  if (!prefix) return null;
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const secret = resolveAuthSecret()?.secret;
  if (!secret) throw new Error("auth secret missing");
  const { hmacSha256Hex } = await import("@/lib/audit-chain");
  return hmacSha256Hex(`session-binding:${secret}`, prefix);
}

/**
 * True when the session may proceed in this request context. Soft drift is
 * marked and notified once per episode; hard drift needs a fresh step-up
 * proof to re-anchor, otherwise the session is refused here (the member
 * signs in again in the new context, the old session stays bound to the
 * old one). Also enforces the absolute cap from the database anchor, so
 * the step-up createdAt reset cannot stretch a session.
 */
export async function enforceSessionBinding(
  session: BoundSession,
  publicUserId: string,
  request: Request,
): Promise<boolean> {
  if (!sessionHardeningEnabled()) return true;
  const { sql } = await import("@/shared/platform/neon");
  const { trustedClientIp } = await import("@/shared/platform/client-ip");
  const currentIp = trustedClientIp(request.headers);
  const currentUa = request.headers.get("user-agent");
  const current = {
    uaFamily: userAgentFamily(currentUa),
    ipPrefixHash: await prefixHash(currentIp),
  };

  const rows = (await sql`
    select anchor_ip_hash, anchor_ua_family, drift_state, notified_at, absolute_expires_at
      from public.rout_session_binding_read(${session.id}::uuid)`) as BindingRow[];
  const row = rows[0];
  if (!row) return false; // session vanished under us: fail closed
  const absolute = row.absolute_expires_at ? new Date(row.absolute_expires_at).getTime() : null;
  if (absolute !== null && Date.now() >= absolute) return false;

  const anchor =
    row.anchor_ua_family !== null
      ? { ipPrefixHash: row.anchor_ip_hash, uaFamily: row.anchor_ua_family }
      : {
          // Zero-IP (db/0334): Better Auth stores no session address
          // (disableIpTracking), so a new session has nothing to anchor
          // from. Anchor the first enforced request's prefix hash
          // instead — keyed HMAC of the /24-/48 only, never an address
          // at rest; the UA-family anchor still comes from creation.
          // Sessions created before zero-IP keep their recorded anchor.
          ipPrefixHash: (await prefixHash(session.ipAddress)) ?? current.ipPrefixHash,
          uaFamily: userAgentFamily(session.userAgent),
        };
  const verdict: DriftVerdict = classifyDrift(anchor, current);
  const { recordSecurityEvent } = await import("@/lib/audit-log.server");

  if (verdict === "hard") {
    const { readRequestCookie } = await import("@/lib/request-context");
    const { STEP_UP_COOKIE } = await import("./step-up-rules");
    const { verifyStepUpCookie } = await import("./step-up.server");
    const proof = await verifyStepUpCookie(readRequestCookie(STEP_UP_COOKIE), publicUserId).catch(
      () => null,
    );
    if (!proof) {
      await recordSecurityEvent({
        eventType: "session.context_drift_hard",
        userId: publicUserId,
        userAgent: currentUa,
        payload: {
          sessionId: session.id,
          anchorFamily: anchor.uaFamily,
          currentFamily: current.uaFamily,
        },
      });
      // Record the ORIGINAL anchor, never the current context: with no
      // binding row yet the definer inserts the anchor it is handed, so
      // handing it the drifted context would anchor the session to the
      // replay that was just refused and let the next one straight in.
      await writeBinding(session.id, anchor.ipPrefixHash, anchor.uaFamily, "hard", false, false);
      return false;
    }
    // Fresh step-up in the new context: re-anchor to it.
    await writeBinding(session.id, current.ipPrefixHash, current.uaFamily, "ok", true, false);
    await recordSecurityEvent({
      eventType: "session.context_reanchored",
      userId: publicUserId,
      userAgent: currentUa,
      payload: { sessionId: session.id, method: proof },
    });
    return true;
  }

  const notify = verdict === "soft" && row.drift_state !== "soft" && !row.notified_at;
  if (row.anchor_ua_family === null || verdict !== row.drift_state || notify) {
    await writeBinding(session.id, anchor.ipPrefixHash, anchor.uaFamily, verdict, false, notify);
  }
  if (notify) {
    await recordSecurityEvent({
      eventType: "session.context_drift_soft",
      userId: publicUserId,
      userAgent: currentUa,
      payload: { sessionId: session.id },
    });
    const { later, notifySessionDrift } = await import("@/lib/site-mail.server");
    later(() => notifySessionDrift(publicUserId, currentUa));
  }
  return true;
}

async function writeBinding(
  sessionId: string,
  anchorIpHash: string | null,
  anchorUaFamily: string,
  driftState: DriftVerdict,
  reanchor: boolean,
  markNotified: boolean,
): Promise<void> {
  const { sql } = await import("@/shared/platform/neon");
  await sql`
    select public.rout_session_binding_write(
      ${sessionId}::uuid, ${anchorIpHash}, ${anchorUaFamily}, ${driftState},
      ${reanchor}, ${markNotified})`;
}
