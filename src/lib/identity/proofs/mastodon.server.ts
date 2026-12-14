import { z } from "zod";
import { normalizeIdentityIssuer } from "../link-rules";
import { pinnedOutboundFetch } from "@/lib/security/ssrf-guard.server";

export async function validateMastodonProof(origin: string, accessToken: string) {
  const issuer = normalizeIdentityIssuer(origin);
  const url = new URL(issuer);
  if (url.pathname !== "/" || url.port) throw new Error("invalid_mastodon_origin");
  let response: Response;
  try {
    response = await pinnedOutboundFetch(`${issuer}/api/v1/accounts/verify_credentials`, {
      headers: { authorization: `Bearer ${accessToken}` },
    }, { timeoutMs: 10000, maxBytes: 256 * 1024 });
  } catch {
    throw new Error("invalid_mastodon_origin");
  }
  if (!response.ok) throw new Error("mastodon_proof_failed");
  const raw = await response.text();
  const profile = z.object({ id: z.string().regex(/^\d+$/).max(100), acct: z.string().min(1).max(300) }).parse(JSON.parse(raw));
  return { issuer, providerSub: profile.id, displayHandle: profile.acct, proofMethod: "oauth_userinfo" as const,
    proofDigest: new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))) };
}