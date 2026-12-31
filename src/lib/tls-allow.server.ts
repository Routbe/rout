import { tlsDomain } from "./selfhost-policy";

export async function tlsAllowResponse(
  request: Request,
  enabled: boolean,
  resolveDomain: (domain: string) => Promise<boolean>,
): Promise<Response> {
  const headers = { "Cache-Control": "no-store" };
  if (!enabled) return new Response("Forbidden", { status: 403, headers });
  const params = new URL(request.url).searchParams;
  const domain = params.getAll("domain").length === 1 ? tlsDomain(params.get("domain")) : null;
  if (!domain) return new Response("Forbidden", { status: 403, headers });
  try {
    if (await resolveDomain(domain)) return new Response(null, { status: 204, headers });
  } catch { /* No certificate may be issued during a database outage. */ }
  return new Response("Forbidden", { status: 403, headers });
}

export async function handleTlsAllow(request: Request): Promise<Response> {
  return tlsAllowResponse(request, process.env["SELFHOST_ENABLED"] === "true", async (domain) => {
    const { edgeTlsAllowed } = await import("./subdomain.server");
    if (domain === "u.rout.be" || domain === "r.rout.be" ||
        domain.endsWith(".u.rout.be") || domain.endsWith(".r.rout.be")) {
      return edgeTlsAllowed(domain);
    }
    const { sql } = await import("@/shared/platform/neon");
    // The existing definer resolves only the exact, currently attached verified domain.
    // Deleted workspaces and detached domains cannot resolve; no wildcard or parent match.
    const rows = await sql`select public.rout_workspace_slug_for_domain(${domain}) as slug`;
    return typeof rows[0]?.["slug"] === "string" && rows[0]["slug"].length > 0;
  });
}