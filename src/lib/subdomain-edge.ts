/**
 * Pure u/r edge host parsing (Vercel-exit fase 2).
 * Only exactly one label under u.rout.be / r.rout.be is a member host;
 * deeper names and lookalikes are invalid, never a profile lookup.
 */
export type EdgeHost =
  | { kind: "apex"; namespace: "u" | "r" }
  | { kind: "member"; namespace: "u" | "r"; label: string }
  | { kind: "invalid" };

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function parseEdgeHost(host: string | null): EdgeHost | null {
  if (!host) return null;
  const clean = host.toLowerCase().replace(/:\d+$/, "");
  if (clean.endsWith(".")) return { kind: "invalid" };
  if (clean === "u.rout.be" || clean === "r.rout.be")
    return { kind: "apex", namespace: clean[0] as "u" | "r" };
  for (const ns of ["u", "r"] as const) {
    const suffix = `.${ns}.rout.be`;
    if (clean.endsWith(suffix)) {
      const label = clean.slice(0, -suffix.length);
      return LABEL.test(label)
        ? { kind: "member", namespace: ns, label }
        : { kind: "invalid" };
    }
  }
  return null;
}

/** Canonical 301 target on rout.be; fixed host, no open redirect. */
export function edgeRedirectTarget(edge: EdgeHost, url: URL): string | null {
  if (edge.kind === "invalid") return null;
  const path = url.pathname === "/" ? "" : url.pathname;
  if (path.includes("\\") || path.startsWith("//")) return null;
  if (edge.kind === "apex") return `https://rout.be${path || "/"}${url.search}`;
  const profile = edge.namespace === "u" ? `/u/${edge.label}` : `/@${edge.label}`;
  return `https://rout.be${profile}${path}${url.search}`;
}
