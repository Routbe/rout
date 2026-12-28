/**
 * Contract layer (ADR-000): verification-decision mail as a typed
 * contract. The admin portal depends on this contract, never on the
 * mail connector directly; the Brevo implementation stays behind it
 * (future: rout-mail / rout-connectors behind a rout-spec API).
 */
export {
  sendVerificationApproved,
  sendVerificationRejected,
} from "@/lib/brevo/client";
