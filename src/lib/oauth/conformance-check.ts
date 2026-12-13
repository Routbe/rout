/**
 * Discovery-document checks for the OIDF conformance harness: what the
 * FAPI 2.0 Security Profile / Message Signing and OIDC Basic plans will
 * read from /.well-known/openid-configuration, evaluated offline so a
 * staging run fails fast with a readable gap list instead of a suite
 * full of red modules. Pure: input is the parsed metadata JSON.
 */
export type ConformanceFinding = { level: "pass" | "gap" | "fail"; check: string; detail: string };

const arr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

export function evaluateDiscovery(meta: Record<string, unknown>): ConformanceFinding[] {
  const out: ConformanceFinding[] = [];
  const add = (level: ConformanceFinding["level"], check: string, detail: string) => out.push({ level, check, detail });
  const issuer = typeof meta["issuer"] === "string" ? meta["issuer"] : "";
  add(issuer.startsWith("https://") ? "pass" : "fail", "issuer", issuer || "ontbreekt of geen https");
  for (const ep of ["authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"]) {
    const v = meta[ep];
    add(typeof v === "string" && v.startsWith(issuer) ? "pass" : "fail", ep, String(v ?? "ontbreekt"));
  }
  const responseTypes = arr(meta["response_types_supported"]);
  add(responseTypes.length === 1 && responseTypes[0] === "code" ? "pass" : "fail",
    "response_types_supported", responseTypes.join(",") || "ontbreekt");
  add(arr(meta["code_challenge_methods_supported"]).includes("S256") ? "pass" : "fail",
    "PKCE S256", arr(meta["code_challenge_methods_supported"]).join(",") || "ontbreekt");
  add(meta["authorization_response_iss_parameter_supported"] === true ? "pass" : "fail",
    "RFC 9207 iss", String(meta["authorization_response_iss_parameter_supported"] ?? "ontbreekt"));
  // PAR: endpoint is a hard FAPI 2.0 requirement; require_* may stay
  // false globally while public clients exist (per-client enforcement).
  add(typeof meta["pushed_authorization_request_endpoint"] === "string" ? "pass" : "gap",
    "PAR endpoint (RFC 9126)", String(meta["pushed_authorization_request_endpoint"] ?? "ontbreekt — FAPI 2.0 blokkerend"));
  add(meta["require_pushed_authorization_requests"] === true ? "pass" : "gap",
    "PAR verplicht", "false — globaal eerlijk zolang publieke clients bestaan; fapi2-profielclients worden per-client afgedwongen (db/0328)");
  const authMethods = arr(meta["token_endpoint_auth_methods_supported"]);
  add(authMethods.includes("private_key_jwt") ? "pass" : "fail",
    "private_key_jwt", authMethods.join(",") || "ontbreekt");
  add(authMethods.some((m) => m.startsWith("client_secret") || m === "none") ? "gap" : "pass",
    "client-auth alleen FAPI", "secret/none aanwezig voor niet-FAPI clients — suite-variant private_key_jwt kiezen");
  const dpopAlgs = arr(meta["dpop_signing_alg_values_supported"]);
  add(dpopAlgs.length > 0 && dpopAlgs.every((a) => a !== "Ed25519") ? "pass" : "fail",
    "DPoP algs (JOSE-namen)", dpopAlgs.join(",") || "ontbreekt");
  add(arr(meta["id_token_signing_alg_values_supported"]).includes("ES256") ? "pass" : "fail",
    "ID-token ES256", arr(meta["id_token_signing_alg_values_supported"]).join(",") || "ontbreekt");
  // Message Signing (separate profile, gaps are expected until JAR/JARM land).
  add(meta["request_parameter_supported"] === true ? "pass" : "gap",
    "JAR request parameter (RFC 9101)", String(meta["request_parameter_supported"] ?? "ontbreekt"));
  add(arr(meta["response_modes_supported"]).includes("jwt") ? "pass" : "gap",
    "JARM response_mode=jwt", arr(meta["response_modes_supported"]).join(",") || "ontbreekt");
  return out;
}

export function summarizeFindings(findings: ConformanceFinding[]): { pass: number; gap: number; fail: number } {
  return {
    pass: findings.filter((f) => f.level === "pass").length,
    gap: findings.filter((f) => f.level === "gap").length,
    fail: findings.filter((f) => f.level === "fail").length,
  };
}
