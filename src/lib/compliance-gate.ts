/**
 * Pinnacle compliance gate: pure evaluator (docs/security/COMPLIANCE-GATE.md).
 *
 * One invariant list, fail-closed, no check passes on a placeholder or a
 * skipped probe: an unobserved surface is a failure, not a pass. The CLI
 * (scripts/compliance-gate.ts) gathers observations read-only; this module
 * only judges them, so fixtures can prove every rule without a network.
 *
 * Profiles:
 * - "current": what production must already satisfy today (browser
 *   hardening from #67, health schema, security.txt). Known pinnacle gaps
 *   (no AAAA, long-lived non-P-384 leaf, COEP report-only on public
 *   pages, unsigned security.txt, no PQ group proof) are warnings.
 * - "pinnacle": the Phase 5 end state. Every warning above is a failure:
 *   native dual-stack, ECDSA P-384 leaf with <= 6-day validity,
 *   X25519MLKEM768 negotiated, COEP enforced everywhere, PGP-signed
 *   security.txt, DNSSEC validated, CAA pinned.
 */

export type ComplianceProfile = "current" | "pinnacle";
export type CheckStatus = "pass" | "warn" | "fail";

export interface ComplianceCheck {
  id: string;
  status: CheckStatus;
  detail: string;
}

export interface ObservedResponse {
  path: string;
  status: number;
  /** Lower-cased header names, as fetch Headers iteration yields. */
  headers: Record<string, string>;
  body?: string;
}

export interface TlsObservation {
  protocol: string | null;
  /** e.g. "ec" / "rsa" from X509Certificate.publicKey.asymmetricKeyType. */
  keyType: string | null;
  /** e.g. "prime256v1" / "secp384r1" for EC keys. */
  namedCurve: string | null;
  validFrom: string | null;
  validTo: string | null;
  subjectAltNames: string[];
  issuer: string | null;
  /** Negotiated group if a capable probe proved it, else null. */
  negotiatedGroup: string | null;
  /** True when observed through a CONNECT proxy: leaf/group may be the proxy's, not the origin's. */
  viaProxy?: boolean;
}

export interface DnsObservation {
  a: string[];
  aaaa: string[];
  caa: string[];
  /** Authenticated-data flag from a validating resolver (DoH AD bit). */
  dnssecValidated: boolean | null;
  dsPresent: boolean | null;
}

export interface ComplianceObservation {
  host: string;
  /** ISO timestamp the observation was taken (security.txt expiry math). */
  observedAt: string;
  responses: ObservedResponse[];
  tls: TlsObservation | null;
  dns: DnsObservation | null;
}

/** Paths whose headers are judged; a missing path fails the gate. */
export const REQUIRED_PATHS = [
  "/",
  "/auth/login",
  "/api/health",
  "/.well-known/security.txt",
  "/.well-known/openid-configuration",
  "/compliance-gate-nonexistent-path",
] as const;

const DAY_MS = 86_400_000;

function header(r: ObservedResponse, name: string): string {
  return r.headers[name] ?? "";
}

function cspDirectives(csp: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const part of csp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const space = trimmed.indexOf(" ");
    if (space === -1) map.set(trimmed, "");
    else map.set(trimmed.slice(0, space), trimmed.slice(space + 1).trim());
  }
  return map;
}

/** Header rules for one response; returns problem strings (empty = clean). */
export function responseHeaderProblems(
  r: ObservedResponse,
  profile: ComplianceProfile,
): { problems: string[]; warnings: string[] } {
  const problems: string[] = [];
  const warnings: string[] = [];
  const csp = cspDirectives(header(r, "content-security-policy"));
  if (csp.size === 0) problems.push("missing Content-Security-Policy");
  const scriptSrc = csp.get("script-src") ?? "";
  if (!scriptSrc.includes("'strict-dynamic'")) problems.push("script-src without 'strict-dynamic'");
  if (!/'nonce-[^']+'/.test(scriptSrc)) problems.push("script-src without per-request nonce");
  if (scriptSrc.includes("'unsafe-inline'")) problems.push("script-src allows 'unsafe-inline'");
  if (scriptSrc.includes("'unsafe-eval'")) problems.push("script-src allows 'unsafe-eval'");
  if (csp.get("object-src") !== "'none'") problems.push("object-src is not 'none'");
  if (csp.get("base-uri") !== "'self'") problems.push("base-uri is not 'self'");
  const frameAncestors = csp.get("frame-ancestors") ?? "";
  if (frameAncestors !== "'self'" && frameAncestors !== "'none'")
    problems.push(`frame-ancestors widened: ${frameAncestors || "(missing)"}`);
  // Trusted Types: enforced, named policies only, never a default policy.
  if (csp.get("require-trusted-types-for") !== "'script'")
    problems.push("require-trusted-types-for 'script' missing");
  const tt = (csp.get("trusted-types") ?? "").split(/\s+/).filter(Boolean);
  if (tt.length === 0) problems.push("trusted-types policy list missing");
  if (tt.includes("default")) problems.push("trusted-types allows a default policy");
  if (tt.includes("'allow-duplicates'")) problems.push("trusted-types allows duplicates");

  if (header(r, "cross-origin-opener-policy") !== "same-origin")
    problems.push("COOP is not same-origin");
  const corp = header(r, "cross-origin-resource-policy");
  if (corp !== "same-origin" && corp !== "cross-origin")
    problems.push("CORP missing or unexpected");
  const coep = header(r, "cross-origin-embedder-policy");
  const coepReportOnly = header(r, "cross-origin-embedder-policy-report-only");
  if (coep !== "require-corp") {
    const msg = coepReportOnly ? "COEP report-only, not enforced" : "COEP require-corp missing";
    // Auth/secure surfaces must enforce COEP already today; public pages
    // embed third-party frames without CORP (BROWSER-HARDENING.md), so
    // report-only is a current-profile warning and a pinnacle failure.
    if (profile === "pinnacle" || r.path.startsWith("/auth") || r.path.startsWith("/secure"))
      problems.push(msg);
    else warnings.push(msg);
  }

  const hsts = header(r, "strict-transport-security");
  const maxAge = Number(/max-age=(\d+)/.exec(hsts)?.[1] ?? 0);
  if (maxAge < 31_536_000) problems.push("HSTS max-age below one year");
  if (!/includeSubDomains/i.test(hsts)) problems.push("HSTS without includeSubDomains");
  if (!/preload/i.test(hsts)) problems.push("HSTS without preload token");

  if (header(r, "x-content-type-options") !== "nosniff")
    problems.push("X-Content-Type-Options is not nosniff");
  if (header(r, "referrer-policy") !== "no-referrer")
    problems.push("Referrer-Policy is not no-referrer");
  const xfo = header(r, "x-frame-options");
  if (xfo !== "DENY" && xfo !== "SAMEORIGIN") problems.push("X-Frame-Options missing/widened");
  const pp = header(r, "permissions-policy");
  if (!pp.includes("publickey-credentials-get=(self)"))
    problems.push("Permissions-Policy does not scope WebAuthn to self");
  if (!pp.includes("camera=()") || !pp.includes("microphone=()"))
    problems.push("Permissions-Policy leaves camera/microphone open");
  return { problems, warnings };
}

export function parseSecurityTxt(body: string): Map<string, string[]> {
  const fields = new Map<string, string[]>();
  for (const line of body.split(/\r?\n/)) {
    const m = /^([A-Za-z-]+):\s*(.+)$/.exec(line.trim());
    if (!m) continue;
    const key = m[1].toLowerCase();
    fields.set(key, [...(fields.get(key) ?? []), m[2].trim()]);
  }
  return fields;
}

export function securityTxtProblems(
  body: string | undefined,
  host: string,
  observedAt: string,
  profile: ComplianceProfile,
): { problems: string[]; warnings: string[] } {
  const problems: string[] = [];
  const warnings: string[] = [];
  if (!body) return { problems: ["security.txt body not observed"], warnings };
  const fields = parseSecurityTxt(body);
  if (!fields.get("contact")?.length) problems.push("security.txt without Contact");
  const expires = fields.get("expires")?.[0];
  const expiresAt = expires ? Date.parse(expires) : NaN;
  const now = Date.parse(observedAt);
  if (!expires || Number.isNaN(expiresAt)) problems.push("security.txt without valid Expires");
  else if (expiresAt <= now) problems.push("security.txt Expires is in the past");
  else if (expiresAt - now > 366 * DAY_MS)
    problems.push("security.txt Expires more than a year out (RFC 9116)");
  const canonical = fields.get("canonical")?.[0];
  if (canonical !== `https://${host}/.well-known/security.txt`)
    problems.push("security.txt Canonical does not match this host");
  if (!fields.get("policy")?.length) warnings.push("security.txt without Policy");
  const signed = body.includes("-----BEGIN PGP SIGNED MESSAGE-----");
  if (!signed) {
    const msg = "security.txt not PGP-signed (no published key yet)";
    if (profile === "pinnacle") problems.push(msg);
    else warnings.push(msg);
  } else if (!fields.get("encryption")?.length) {
    problems.push("signed security.txt without Encryption field");
  }
  return { problems, warnings };
}

export function healthProblems(body: string | undefined): string[] {
  if (!body) return ["health body not observed"];
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return ["health body is not JSON"];
  }
  const h = parsed as Record<string, unknown>;
  const problems: string[] = [];
  if (h.status !== "operational" && h.status !== "degraded")
    problems.push(`health status outside schema: ${String(h.status)}`);
  if (typeof h.latency_ms !== "number" || !(h.latency_ms >= 0))
    problems.push("health latency_ms is not a non-negative number");
  if (typeof h.schema !== "string" || !/^\d{4}$/.test(h.schema))
    problems.push("health schema is not a 4-digit migration level");
  const extra = Object.keys(h).filter((k) => !["status", "latency_ms", "schema"].includes(k));
  if (extra.length) problems.push(`health leaks extra fields: ${extra.join(",")}`);
  return problems;
}

function statusFor(problems: string[], warnings: string[]): CheckStatus {
  return problems.length ? "fail" : warnings.length ? "warn" : "pass";
}

export function evaluateCompliance(
  obs: ComplianceObservation,
  profile: ComplianceProfile,
): ComplianceCheck[] {
  const checks: ComplianceCheck[] = [];
  const byPath = new Map(obs.responses.map((r) => [r.path, r]));

  // Headers on every required surface, whatever the status code: a 404 or
  // redirect without the header set is exactly the leak this gate exists
  // to catch, so status codes never excuse missing headers.
  for (const path of REQUIRED_PATHS) {
    const r = byPath.get(path);
    if (!r) {
      checks.push({ id: `headers:${path}`, status: "fail", detail: "path not observed" });
      continue;
    }
    const { problems, warnings } = responseHeaderProblems(r, profile);
    checks.push({
      id: `headers:${path}`,
      status: statusFor(problems, warnings),
      detail: [`HTTP ${r.status}`, ...problems, ...warnings].join("; "),
    });
  }
  const notFound = byPath.get("/compliance-gate-nonexistent-path");
  checks.push({
    id: "status:404",
    status: notFound?.status === 404 ? "pass" : "fail",
    detail: `nonexistent path answered HTTP ${notFound?.status ?? "unobserved"}`,
  });

  const sec = securityTxtProblems(
    byPath.get("/.well-known/security.txt")?.body,
    obs.host,
    obs.observedAt,
    profile,
  );
  checks.push({
    id: "security.txt",
    status: statusFor(sec.problems, sec.warnings),
    detail: [...sec.problems, ...sec.warnings].join("; ") || "RFC 9116 fields valid",
  });

  const health = healthProblems(byPath.get("/api/health")?.body);
  checks.push({
    id: "health-schema",
    status: health.length ? "fail" : "pass",
    detail: health.join("; ") || "status/latency_ms/schema only",
  });

  // TLS: protocol, leaf key, lifetime, SAN, PQ group.
  if (!obs.tls) {
    checks.push({ id: "tls", status: "fail", detail: "TLS not observed" });
  } else {
    const t = obs.tls;
    checks.push({
      id: "tls:protocol",
      status: t.protocol === "TLSv1.3" ? "pass" : "fail",
      detail: `negotiated ${t.protocol ?? "unknown"}`,
    });
    const isP384 = t.keyType === "ec" && t.namedCurve === "secp384r1";
    checks.push({
      id: "tls:leaf-key",
      status: isP384 ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: `leaf key ${t.keyType ?? "unknown"}${t.namedCurve ? `/${t.namedCurve}` : ""}, target ec/secp384r1`,
    });
    const lifetimeDays =
      t.validFrom && t.validTo ? (Date.parse(t.validTo) - Date.parse(t.validFrom)) / DAY_MS : NaN;
    const shortLived = Number.isFinite(lifetimeDays) && lifetimeDays <= 6.5;
    checks.push({
      id: "tls:leaf-lifetime",
      status: shortLived ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: Number.isFinite(lifetimeDays)
        ? `validity ${lifetimeDays.toFixed(1)} days, target <= 6 (shortlived profile + ARI)`
        : "validity window unobserved",
    });
    checks.push({
      id: "tls:san",
      status: t.subjectAltNames.some(
        (s) => s === obs.host || s === `*.${obs.host.split(".").slice(1).join(".")}`,
      )
        ? "pass"
        : "fail",
      detail: `SANs ${t.subjectAltNames.join(",") || "(none)"}`,
    });
    if (t.viaProxy) {
      checks.push({
        id: "tls:origin-proof",
        status: profile === "pinnacle" ? "fail" : "warn",
        detail: `TLS observed through a CONNECT proxy (issuer ${t.issuer ?? "unknown"}); leaf key/lifetime/group are not origin proof`,
      });
    }
    const pq = (t.negotiatedGroup ?? "").toLowerCase().includes("mlkem768");
    checks.push({
      id: "tls:pq-group",
      status: pq ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: pq
        ? `negotiated ${t.negotiatedGroup}`
        : "X25519MLKEM768 not proven by a capable probe",
    });
  }

  // DNS: dual-stack, DNSSEC, CAA.
  if (!obs.dns) {
    checks.push({ id: "dns", status: "fail", detail: "DNS not observed" });
  } else {
    const d = obs.dns;
    checks.push({
      id: "dns:dual-stack",
      status: d.a.length && d.aaaa.length ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: `A=${d.a.length} AAAA=${d.aaaa.length} (native dual-stack, no IPv4-only fallback)`,
    });
    const dnssecOk = d.dnssecValidated === true && d.dsPresent === true;
    checks.push({
      id: "dns:dnssec",
      status: dnssecOk ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: `AD=${String(d.dnssecValidated)} DS=${String(d.dsPresent)}`,
    });
    const caaPinned = d.caa.some(
      (v) => v.includes("accounturi=") && v.includes("validationmethods=dns-01"),
    );
    checks.push({
      id: "dns:caa",
      status: caaPinned ? "pass" : profile === "pinnacle" ? "fail" : "warn",
      detail: d.caa.length ? `CAA ${d.caa.join(" | ")}` : "no CAA records",
    });
  }

  return checks;
}

export function gateVerdict(checks: ComplianceCheck[]): "pass" | "fail" {
  return checks.some((c) => c.status === "fail") ? "fail" : "pass";
}
