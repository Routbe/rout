/**
 * Contract layer (ADR-000): quarantined-account recovery review as a
 * typed contract. The admin portal depends on this contract, never on
 * the quarantine TCB directly; binding-token handling stays behind it
 * (future: rout-tcb behind a rout-spec API).
 */
export {
  approveRecoveryRequest,
  denyRecoveryRequest,
  listRecoveryRequests,
  type RecoveryRequestRow,
} from "@/lib/auth/quarantine.server";
