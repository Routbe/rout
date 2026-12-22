/** Where a customer's domain must point for links to resolve (pure, client-safe).
 * Own edge only: a CNAME (or provider ALIAS/ANAME flattening at the apex)
 * to edge.rout.be. No vendor A-record target is published: the edge
 * addresses may rotate behind that name without customer action. */
export const DOMAIN_CNAME_TARGET = "edge.rout.be";
