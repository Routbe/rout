/**
 * Layer 2 register checks. VIES (EU VAT, covers the Belgian KBO enterprise number) and GLEIF
 * (LEI). Only the outcome, the country, a digest of the register answer and, on opt-in, the
 * register name leave this module; the register number itself is reduced to a keyed nullifier.
 */
import { evidenceDigest, normalizeLei, normalizeVat, organisationNullifier } from "./proofs";
import type { RegisterKind } from "./proofs";
import { z } from "zod";

export type RegisterResult =
  | { ok: true; kind: RegisterKind; country: string; name: string | null; nullifier: Uint8Array; evidence: Uint8Array }
  | { ok: false; reason: "invalid_number" | "not_found" | "inactive" | "register_unavailable" };

type Fetch = typeof fetch;
const TIMEOUT_MS = 10000;
const viesResponse = z.object({
  isValid: z.boolean().optional(), valid: z.boolean().optional(),
  name: z.string().nullable().optional(), requestDate: z.string().optional(), userError: z.string().optional(),
}).refine((b) => b.isValid !== undefined || b.valid !== undefined)
  .refine((b) => b.isValid === undefined || b.valid === undefined || b.isValid === b.valid);

// A successful lookup must describe the requested entity, not merely an active entity.
const gleifResponse = z.object({
  data: z.object({
    id: z.string(),
    type: z.literal("lei-records"),
    attributes: z.object({
      lei: z.string(),
      entity: z.object({
        legalName: z.object({ name: z.string() }),
        legalAddress: z.object({ country: z.string().regex(/^[A-Z]{2}$/) }),
        status: z.string(),
      }),
      registration: z.object({ status: z.string(), nextRenewalDate: z.string().optional() }),
    }),
  }),
});

export async function checkVat(raw: string, pepper: string, fetchImpl: Fetch = fetch): Promise<RegisterResult> {
  const vat = normalizeVat(raw);
  if (!vat) return { ok: false, reason: "invalid_number" };
  let body: z.infer<typeof viesResponse>;
  try {
    const res = await fetchImpl(`https://ec.europa.eu/taxation_customs/vies/rest-api/ms/${vat.country}/vat/${vat.number}`, {
      headers: { accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) return { ok: false, reason: "register_unavailable" };
    const parsed = viesResponse.safeParse(await res.json());
    if (!parsed.success) return { ok: false, reason: "register_unavailable" };
    body = parsed.data;
  } catch {
    return { ok: false, reason: "register_unavailable" };
  }
  if (body.userError && body.userError !== "VALID" && body.userError !== "INVALID") return { ok: false, reason: "register_unavailable" };
  if ((body.userError === "INVALID" && (body.isValid ?? body.valid) === true) || (body.userError === "VALID" && (body.isValid ?? body.valid) === false)) return { ok: false, reason: "register_unavailable" };
  if (!(body.isValid ?? body.valid)) return { ok: false, reason: "not_found" };
  const name = cleanName(body.name);
  const id = `${vat.country}${vat.number}`;
  return {
    ok: true, kind: "vat_vies", country: vat.country, name,
    nullifier: organisationNullifier("vat_vies", id, pepper),
    evidence: evidenceDigest("rout.org.vies.v1", [id, "valid", name ?? "", body.requestDate ?? ""]),
  };
}

export async function checkLei(raw: string, pepper: string, fetchImpl: Fetch = fetch): Promise<RegisterResult> {
  const lei = normalizeLei(raw);
  if (!lei) return { ok: false, reason: "invalid_number" };
  let body: z.infer<typeof gleifResponse>;
  try {
    const res = await fetchImpl(`https://api.gleif.org/api/v1/lei-records/${lei}`, {
      headers: { accept: "application/vnd.api+json" }, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (res.status === 404) return { ok: false, reason: "not_found" };
    if (!res.ok) return { ok: false, reason: "register_unavailable" };
    const parsed = gleifResponse.safeParse(await res.json());
    if (!parsed.success) return { ok: false, reason: "register_unavailable" };
    body = parsed.data;
  } catch {
    return { ok: false, reason: "register_unavailable" };
  }
  const a = body.data.attributes;
  if (body.data.id !== lei || a.lei !== lei) return { ok: false, reason: "register_unavailable" };
  const country = a.entity.legalAddress.country;
  if (a.entity.status !== "ACTIVE" || !["ISSUED", "PENDING_TRANSFER", "PENDING_ARCHIVAL"].includes(a.registration.status)) {
    return { ok: false, reason: "inactive" };
  }
  const name = cleanName(a.entity.legalName.name);
  return {
    ok: true, kind: "lei_gleif", country, name,
    nullifier: organisationNullifier("lei_gleif", lei, pepper),
    evidence: evidenceDigest("rout.org.gleif.v1", [lei, a.registration.status, name ?? "", a.registration.nextRenewalDate ?? ""]),
  };
}

function cleanName(n: unknown): string | null {
  if (typeof n !== "string") return null;
  const s = n.replace(/\s+/g, " ").trim();
  return s && s !== "---" ? s.slice(0, 200) : null;
}
