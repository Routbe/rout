/**
 * Contract layer (ADR-000): current-session read as a typed contract.
 * Admin diagnostics depend on this contract, never on the session TCB
 * directly (future: id.rout.be / rout-tcb behind a rout-spec API).
 */
export { currentUser, type SessionUser } from "@/lib/auth/session.server";
