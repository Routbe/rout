// @vitest-environment node
/**
 * Adversarial SECURITY DEFINER audit gate (2026-12-14), on top of
 * definer-inventory.test.ts (classification) and
 * definer-public-revoke-0312.test.ts (live PUBLIC/rout_app grants on a
 * full replay, total pinned at 601 there).
 *
 * Verified here against the committed snapshot + inventory:
 * - exact count 601 = 518 public + 83 vault_enclave, classes A-N sum to
 *   it with the documented per-class counts;
 * - every definer pins search_path to pg_catalog, pg_temp;
 * - no definer body runs dynamic SQL (EXECUTE) or creates temp objects,
 *   so a caller-planted pg_temp object has nothing to hijack;
 * - every WRITING definer either carries a caller guard marker or a
 *   token/hash-style argument, or is on the reviewed allowlist below
 *   (trigger, internal/revoked class A/B/C/D, or public-bound with caps
 *   in the body). A new unguarded writer fails here until a human
 *   classifies it — that is the point.
 *
 * Known residual, deliberately not hidden by this gate: guards of the
 * form "no rout.current_user_id context = system" trust the app role
 * to set the context honestly. Closing that needs the rout_system
 * role split (see docs/security/definer-caller-checks.md), not a test.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  definerKey,
  isSecurityDefinerDef,
  searchPathFromDef,
} from "../../scripts/security-definer-policy";

const ROOT = join(__dirname, "..", "..");
type SnapshotFn = { schema: string; name: string; args: string; def: string };
const snapshot = JSON.parse(readFileSync(join(ROOT, "db", "schema.snapshot.json"), "utf8")) as {
  functions: SnapshotFn[];
};
const definers = snapshot.functions.filter((f) => isSecurityDefinerDef(f.def));

const inventory = readFileSync(join(ROOT, "docs", "security", "definer-inventory.md"), "utf8");
const classOf = new Map<string, string>();
let current = "";
for (const line of inventory.split("\n")) {
  const head = /^### ([A-N]) /.exec(line);
  if (head) current = head[1]!;
  const entry = /^- `([^`]+)`/.exec(line);
  if (entry && current) classOf.set(entry[1]!, current);
}

const GUARD =
  /rout_current_user_id|caller_user_id|auth\.uid|anon_caller|current_app_user_id|rout_identity_account_visible|rout_purge_due|rout_booking_ledger_caller|rout_recovery_caller_admin|rout_oauth_can_manage|rout_ws_support_manager|rout_ws_group_manager|rout_caller|rout_require|rout_workspace_role|vault_enclave\.caller|anon_stepup/i;
const WRITES = /\b(insert into|update\s+(public|vault_enclave|neon_auth)\.|delete from)\b/i;
const TOKEN_ARG = /hash|token|secret|code|proof|digest|signature|nonce|tap|state/i;

/**
 * Writing definers with neither a guard marker nor a token-style
 * argument name, each reviewed 2026-12-14: triggers (D), internal
 * helpers whose EXECUTE is revoked from rout_app/PUBLIC (A/B/C, see
 * db/0311 + db/0324), public-bound inserts with caps/visibility checks
 * in the body (K: log_qr_scan, rout_lead_capture_insert, rout_poll_vote,
 * submit_public_feedback; I: rout_recovery_request_file uniform-answer),
 * and capability-argument functions whose argument names hide the
 * token (I: rout_card_token_use n, rout_hw_… nh = nonce hash,
 * rout_protocol_dpop_spend jkt/jti, pake_login_… handshake uuid,
 * confirm/retrieve sdm picc+cmac; H: rout_booking_confirm_paid
 * p_session must match the pending checkout).
 */
const REVIEWED_UNGUARDED_WRITERS = [
  "public.disclosure_head_advance",
  "public.grant_early_verified_promo",
  "public.grant_signup_badges",
  "public.handle_new_user",
  "public.handle_registry_sync_aliases",
  "public.log_qr_scan",
  "public.rout_audit_insert",
  "public.rout_booking_confirm_paid",
  "public.rout_booking_ledger_append",
  "public.rout_booking_ledger_salt",
  "public.rout_booking_lock_type",
  "public.rout_booking_request_create",
  "public.rout_card_token_use",
  "public.rout_handle_registry_move",
  "public.rout_hw_consume_challenge",
  "public.rout_hw_issue_challenge",
  "public.rout_lead_capture_insert",
  "public.rout_physical_key_audit",
  "public.rout_poll_vote",
  "public.rout_protocol_dpop_spend",
  "public.rout_purge_expired_agent_sandboxes",
  "public.rout_qa_charge",
  "public.rout_recovery_request_file",
  "public.rout_shadow_mute_trust",
  "public.rout_trust_end_mandates",
  "public.rout_trust_entity_insert",
  "public.rout_trust_entity_recompute",
  "public.rout_trust_log",
  "public.rout_ws_group_member_revoke",
  "public.seed_demo_content",
  "public.submit_public_feedback",
  "vault_enclave.anon_merge_host",
  "vault_enclave.anon_purge_host",
  "vault_enclave.anon_retire_chain",
  "vault_enclave.confirm_sdm_recovery",
  "vault_enclave.confirm_sdm_tap",
  "vault_enclave.pake_login_claim",
  "vault_enclave.pake_login_granted",
  "vault_enclave.recovery_v4_end",
  "vault_enclave.recovery_v4_lock",
  "vault_enclave.retrieve_sdm_for_recovery",
].sort();

describe("SECURITY DEFINER adversarial audit (601)", () => {
  it("counts exactly 601 definers: 518 public + 83 vault_enclave, classes A-N complete", () => {
    expect(definers).toHaveLength(601);
    expect(definers.filter((f) => f.schema === "public")).toHaveLength(518);
    expect(definers.filter((f) => f.schema === "vault_enclave")).toHaveLength(83);
    const perClass = new Map<string, number>();
    for (const f of definers) {
      const cls = classOf.get(definerKey(f.schema, f.name, f.args));
      expect(cls, definerKey(f.schema, f.name, f.args)).toBeDefined();
      perClass.set(cls!, (perClass.get(cls!) ?? 0) + 1);
    }
    expect(Object.fromEntries([...perClass.entries()].sort())).toEqual({
      A: 71,
      B: 7,
      C: 19,
      D: 20,
      E: 148,
      F: 76,
      G: 121,
      H: 12,
      I: 36,
      J: 4,
      K: 44,
      L: 17,
      M: 15,
      N: 11,
    });
  });

  it("every definer pins search_path and none runs dynamic SQL or temp DDL", () => {
    for (const f of definers) {
      const key = definerKey(f.schema, f.name, f.args);
      expect((searchPathFromDef(f.def) ?? []).join(", "), key).toBe("pg_catalog, pg_temp");
      expect(f.def, key).not.toMatch(/\bexecute\s+(format|pg_catalog\.format|'|")/i);
      expect(f.def, key).not.toMatch(/create\s+(temp|temporary)\s/i);
    }
  });

  it("no writing definer is unguarded outside the reviewed allowlist", () => {
    const unguarded = definers
      .filter((f) => WRITES.test(f.def) && !GUARD.test(f.def) && !TOKEN_ARG.test(f.args))
      .map((f) => `${f.schema}.${f.name}`)
      .sort();
    expect(unguarded).toEqual(REVIEWED_UNGUARDED_WRITERS);
  });
});
