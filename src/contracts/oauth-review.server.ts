/**
 * Contract layer (ADR-000): developer-app verification review as a typed
 * contract. The admin portal depends on this contract, never on the OAuth
 * provider TCB directly (future: rout-tcb behind a rout-spec API).
 */
export {
  listPendingVerifications,
  reviewVerification,
} from "@/lib/oauth/provider.server";
