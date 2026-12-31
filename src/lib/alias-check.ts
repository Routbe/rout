import { normalizeHandle } from "@/shared/lib/profile";
import { strictHandleIssue } from "@/shared/lib/handle-validation";
import { sanitizeHandleInput } from "@/shared/lib/sanitizeHandle";

/** Live availability probes per member per minute (counted in Neon, fail-closed). */
export const ALIAS_CHECK_RULE = { limit: 30, windowSec: 60 } as const;

/**
 * Strict gate in front of the /u/ availability probe: the typed name must already
 * be its own canonical form. Unicode look-alikes, full-width letters, mixed case
 * tricks that fold to another name, or anything the normaliser would rewrite are
 * refused instead of being checked as a different name.
 */
export function aliasCheckInputIssue(raw: string): "invalid" | null {
  const typed = sanitizeHandleInput(raw);
  if (!typed) return "invalid";
  // No hidden rewriting: spaces, percent-escapes and the like are refused, not folded away.
  if (raw.trim().replace(/^@+/, "").toLowerCase() !== typed) return "invalid";
  if (typed !== typed.normalize("NFKC")) return "invalid";
  if (strictHandleIssue(typed, { alias: true })) return "invalid";
  if (normalizeHandle(typed) !== typed) return "invalid";
  return null;
}
