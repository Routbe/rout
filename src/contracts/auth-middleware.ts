/**
 * Contract layer (ADR-000): server-function auth middleware as a typed
 * contract. The admin portal depends on this contract, never on the
 * identity TCB directly; session resolution stays behind it
 * (future: rout-tcb behind a rout-spec API, rout-admin as a leaf client).
 */
export {
  optionalAuth,
  requireAuth,
  requireSudo,
  type SudoLabel,
} from "@/lib/auth/middleware";
