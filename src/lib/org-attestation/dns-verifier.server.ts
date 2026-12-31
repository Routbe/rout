/**
 * Layer 1 proof lookups. DNS goes over DoH (JSON API) and must come back DNSSEC-validated (AD
 * flag), as db/0300 requires for dns_txt. The well-known file is fetched over HTTPS without
 * following redirects (a redirect could hand the proof to another host).
 *
 * Result "error" means the lookup itself failed: callers never treat that as "absent", so a
 * resolver outage cannot lapse a seal.
 */
import { expectedProof, txtRecordName, unquoteTxt } from "./proofs";
import { pinnedOutboundFetch, validateOutboundUrl } from "@/lib/security/ssrf-guard.server";
import { EU_DOH_ENDPOINTS, decodeDohResponse, dohQuery, dohWireUrl } from "@/shared/platform/doh-eu.server";

export type ProofResult = { status: "present" } | { status: "absent"; reason: string } | { status: "error"; reason: string };

const TIMEOUT_MS = 6000;

type Fetch = typeof fetch;

interface DohAnswer { type: number; data: string }
interface DohResponse { Status: number; AD?: boolean; Answer?: DohAnswer[] }

export async function checkDnsTxt(domain: string, workspaceId: string, nonce: string, fetchImpl: Fetch = fetch): Promise<ProofResult> {
  const want = expectedProof(workspaceId, nonce);
  if (fetchImpl === fetch) {
    try {
      const answer = await dohQuery(txtRecordName(domain), "TXT", { timeoutMs: TIMEOUT_MS, requireAd: true });
      return interpretDoh({ Status: answer.status, AD: answer.ad, Answer: answer.records.map((r) => ({ type: r.type, data: r.data })) }, want);
    } catch (e) {
      return { status: "error", reason: e instanceof Error && e.message === "DNSSEC AD required" ? "dnssec_required" : "doh_unreachable" };
    }
  }
  let lastError = "doh_unreachable";
  // EU resolvers only (DNS4EU, then Quad9). An unvalidated answer is
  // an error, not an absence: try the next resolver before refusing,
  // exactly as before, so one resolver's AD failure cannot lapse a seal.
  for (const base of EU_DOH_ENDPOINTS) {
    try {
      const url = dohWireUrl(base, txtRecordName(domain), "TXT");
      const res = await fetchImpl(url, {
        headers: { accept: "application/dns-message" },
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!res.ok) { lastError = `doh_http_${res.status}`; continue; }
      const answer = decodeDohResponse(new Uint8Array(await res.arrayBuffer()));
      const proof = interpretDoh({
        Status: answer.status,
        AD: answer.ad,
        Answer: answer.records.map((r) => ({ type: r.type, data: r.data })),
      }, want);
      if (proof.status !== "error") return proof;
      lastError = proof.reason;
    } catch (e) {
      lastError = e instanceof Error ? e.name : "doh_failed";
    }
  }
  return { status: "error", reason: lastError };
}

/** Exported for tests. NXDOMAIN (3) is a definite absence; SERVFAIL etc. are lookup errors. */
export function interpretDoh(body: DohResponse, want: string): ProofResult {
  if (!body || typeof body !== "object" || !Number.isInteger(body.Status)) return { status: "error", reason: "invalid_dns_response" };
  if (body.Status === 3) return body.AD === true ? { status: "absent", reason: "nxdomain" } : { status: "error", reason: "dnssec_required" };
  if (body.Status !== 0) return { status: "error", reason: `dns_status_${body.Status}` };
  // Unauthenticated negative answers must not revoke a previously valid seal either.
  if (body.AD !== true) return { status: "error", reason: "dnssec_required" };
  if (body.Answer !== undefined && (!Array.isArray(body.Answer) || body.Answer.some((a) => !a || typeof a.type !== "number" || typeof a.data !== "string"))) return { status: "error", reason: "invalid_dns_response" };
  const values = (body.Answer ?? []).filter((a) => a.type === 16).map((a) => unquoteTxt(a.data).trim().toLowerCase());
  if (!values.includes(want)) return { status: "absent", reason: values.length ? "value_mismatch" : "no_record" };
  return { status: "present" };
}

export async function checkWellKnown(domain: string, workspaceId: string, nonce: string, fetchImpl: Fetch = fetch, validate: typeof validateOutboundUrl = validateOutboundUrl): Promise<ProofResult> {
  try {
    const signal = AbortSignal.timeout(TIMEOUT_MS);
    const target = `https://${domain}/.well-known/rout.json`;
    // Production path: central pinned egress guard (no second DNS
    // resolution). Injected fetch/validate pairs are the test seam.
    const res =
      fetchImpl === fetch
        ? await pinnedOutboundFetch(target, { headers: { accept: "application/json" } }, { timeoutMs: TIMEOUT_MS, maxBytes: 4096 })
        : await fetchImpl((await validate(target, signal)).toString(), { redirect: "manual", headers: { accept: "application/json" }, signal });
    if (res.status >= 300 && res.status < 400) return { status: "absent", reason: "redirect_refused" };
    if (res.status === 404 || res.status === 410) return { status: "absent", reason: "not_found" };
    if (!res.ok) return { status: "error", reason: `http_${res.status}` };
    if (Number(res.headers.get("content-length")) > 4096) {
      await res.body?.cancel();
      return { status: "absent", reason: "too_large" };
    }
    const reader = res.body?.getReader();
    if (!reader) return { status: "absent", reason: "invalid_json" };
    const bytes = new Uint8Array(4096);
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size + value.byteLength > bytes.length) {
          await reader.cancel();
          return { status: "absent", reason: "too_large" };
        }
        bytes.set(value, size);
        size += value.byteLength;
      }
      return interpretWellKnown(new TextDecoder().decode(bytes.subarray(0, size)), expectedProof(workspaceId, nonce));
    } finally {
      reader.releaseLock();
    }
  } catch (e) {
    return { status: "error", reason: e instanceof Error ? e.name : "fetch_failed" };
  }
}

/** Accepts {"rout": "<ws>:<nonce>"} or {"workspace_id": "...", "nonce": "..."}. */
export function interpretWellKnown(text: string, want: string): ProofResult {
  let json: unknown;
  try { json = JSON.parse(text); } catch { return { status: "absent", reason: "invalid_json" }; }
  if (!json || typeof json !== "object") return { status: "absent", reason: "invalid_json" };
  const o = json as Record<string, unknown>;
  const got = typeof o["rout"] === "string" ? o["rout"] : typeof o["workspace_id"] === "string" && typeof o["nonce"] === "string" ? `${o["workspace_id"]}:${o["nonce"]}` : "";
  return got.trim().toLowerCase() === want ? { status: "present" } : { status: "absent", reason: "value_mismatch" };
}
