import { useQuery } from "@tanstack/react-query";
import { getQaPublic } from "@/lib/questions.functions";

export type QaSpace = "root" | "alias";

export const qaPublicKey = (space: QaSpace, handle: string) => ["qa-public", space, handle.toLowerCase()] as const;

/** One shared cache entry per profile: hub block, status ring and /ask page reuse it. */
export function useQaPublic(handle: string | null, space: QaSpace) {
  return useQuery({
    queryKey: qaPublicKey(space, handle ?? ""),
    queryFn: () => getQaPublic({ data: { handle: handle ?? "", space } }).then((r) => r.qa),
    enabled: Boolean(handle),
    staleTime: 60_000,
  });
}

/** Public paths for a profile's Q&A. The handle must match the same
 * allowlist the server enforces (questions.functions.ts:
 * ^[A-Za-z0-9._-]{1,64}$), tightened to an alphanumeric first character
 * and no ".." segment; anything else collapses to a fixed placeholder
 * segment. A crafted value can therefore never turn the path into a
 * protocol-relative or cross-origin URL when it lands in an href. */
const QA_HANDLE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export function qaPaths(handle: string, space: QaSpace) {
  const bare = handle.replace(/^@/, "");
  const segment = QA_HANDLE_RE.test(bare) && !bare.includes("..") ? bare : "-";
  const profile = space === "alias" ? `/u/${segment}` : `/${segment}`;
  return { profile, ask: `${profile}/ask` };
}
