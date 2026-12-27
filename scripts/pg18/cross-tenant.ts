/**
 * Adversarial cross-tenant / RLS negative probes (shared definition).
 *
 * One definition, two runners — same pattern as probes.ts:
 *   - offline PGlite full replay: src/test/pg18-role-split-replay.test.ts
 *   - real PostgreSQL 18 + mTLS:  scripts/pg18/replay-and-probe.ts
 *
 * The seed runs as the database owner (fixture setup only). Every
 * case then runs as rout_app inside one transaction with the exact
 * per-request context the app sets (src/lib/db-context.ts:
 * rout.current_user_id / rout.user_id / rout.workspace_id), either
 * as tenant A attacking tenant B's rows, or with no context at all
 * (anonymous). A case passes only on the exact expected outcome:
 *   - "rows:N"  the query succeeds and returns / affects N rows
 *               (SELECT count, or UPDATE/DELETE affected rows);
 *   - "42501"   PostgreSQL refuses with insufficient_privilege
 *               (RLS WITH CHECK or a revoked table privilege).
 * Positive controls (A sees A's own rows) run in the same suite so
 * a blanket denial can never read as isolation.
 *
 * Scope honesty: this proves table-level RLS + revoked-table
 * behaviour for the seeded surfaces below on a replayed schema.
 * It does not prove every SECURITY DEFINER function (that sweep is
 * src/test/rls-non-interference.test.ts, replayed to 0275) and it
 * does not prove the HTTP layer (the vault API negatives live in
 * scripts/har-leak-check.mjs). Known-open findings (F6 duplicate-key
 * oracle, F9 rout_resolve_account e-mail) are deliberately not
 * asserted closed here.
 */

export const XTENANT_A = "00000000-0000-4000-8000-00000000a001";
export const XTENANT_B = "00000000-0000-4000-8000-00000000b001";
export const XTENANT_WS_A = "00000000-0000-4000-8000-00000000a002";
export const XTENANT_WS_B = "00000000-0000-4000-8000-00000000b002";
export const XTENANT_B_MARK = "xtenant-b-secret-9c41";

/** Owner-side fixture seed. Idempotent on a fresh replay. */
export const XTENANT_SEED: string[] = [
  `delete from public.guestbook_entries where owner_id in ('${XTENANT_A}', '${XTENANT_B}')`,
  `delete from public.connected_calendars where user_id in ('${XTENANT_A}', '${XTENANT_B}')`,
  `insert into public.users (id, email) values
     ('${XTENANT_A}', 'xtenant-a@example.test'),
     ('${XTENANT_B}', '${XTENANT_B_MARK}@example.test')
   on conflict (id) do nothing`,
  `insert into public.workspaces (id, name, slug) values
     ('${XTENANT_WS_A}', 'xtenant A ws', 'xtenant-a-ws'),
     ('${XTENANT_WS_B}', 'xtenant B ws', 'xtenant-b-ws')
   on conflict (id) do nothing`,
  `insert into public.workspace_members (workspace_id, user_id, role) values
     ('${XTENANT_WS_A}', '${XTENANT_A}', 'owner'),
     ('${XTENANT_WS_B}', '${XTENANT_B}', 'owner')
   on conflict do nothing`,
  `insert into public.guestbook_entries (owner_id, author_id, body) values
     ('${XTENANT_A}', '${XTENANT_A}', 'xtenant a entry'),
     ('${XTENANT_B}', '${XTENANT_B}', '${XTENANT_B_MARK}')
   `,
  `insert into public.tracked_qrs (user_id, workspace_id, slug, dashboard_token, target_type, target_url) values
     ('${XTENANT_A}', '${XTENANT_WS_A}', 'xtenant-a-qr', 'xtenant-a-token-xxxxxxxxxxxxxxxx', 'url', 'https://rout.be'),
     ('${XTENANT_B}', '${XTENANT_WS_B}', 'xtenant-b-qr', 'xtenant-b-token-xxxxxxxxxxxxxxxx', 'url', 'https://rout.be')
   on conflict do nothing`,
  `insert into public.connected_calendars (user_id, adapter, credentials_ciphertext, credentials_iv, label) values
     ('${XTENANT_B}', 'ics', '${XTENANT_B_MARK}', 'iv', 'xtenant b cal')`,
];

export type CrossTenantCase = {
  name: string;
  /** Tenant context: A attacks B, or null = anonymous (no context). */
  as: typeof XTENANT_A | typeof XTENANT_B | null;
  sql: string;
  expect: "rows:0" | "rows:1" | "42501";
  note: string;
};

export const CROSS_TENANT_CASES: CrossTenantCase[] = [
  // Positive controls first: A's own rows are reachable, so the
  // zeros below are isolation, not a blanket denial.
  { name: "own_guestbook_visible", as: XTENANT_A, expect: "rows:1", note: "A sees A's guestbook entry",
    sql: `select count(*)::int as n from public.guestbook_entries where owner_id = '${XTENANT_A}'` },
  { name: "own_membership_visible", as: XTENANT_A, expect: "rows:1", note: "A sees A's workspace membership",
    sql: `select count(*)::int as n from public.workspace_members where workspace_id = '${XTENANT_WS_A}' and user_id = '${XTENANT_A}'` },
  { name: "own_user_row_visible", as: XTENANT_A, expect: "rows:1", note: "A sees A's user row",
    sql: `select count(*)::int as n from public.users where id = '${XTENANT_A}'` },

  // Cross-tenant reads: B's rows are invisible to A and to anonymous.
  { name: "b_user_row_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot read B's user row (e-mail)",
    sql: `select count(*)::int as n from public.users where id = '${XTENANT_B}'` },
  { name: "b_guestbook_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot read B's guestbook entry",
    sql: `select count(*)::int as n from public.guestbook_entries where owner_id = '${XTENANT_B}'` },
  { name: "b_guestbook_mark_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot find B's marker by body search",
    sql: `select count(*)::int as n from public.guestbook_entries where body like '%${XTENANT_B_MARK}%'` },
  { name: "b_membership_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot enumerate B's workspace members",
    sql: `select count(*)::int as n from public.workspace_members where workspace_id = '${XTENANT_WS_B}'` },
  { name: "b_workspace_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot read B's workspace row",
    sql: `select count(*)::int as n from public.workspaces where id = '${XTENANT_WS_B}'` },
  { name: "b_tracked_qr_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot read B's tracked QR / dashboard token",
    sql: `select count(*)::int as n from public.tracked_qrs where user_id = '${XTENANT_B}'` },
  { name: "b_calendar_hidden", as: XTENANT_A, expect: "rows:0", note: "A cannot read B's connected calendar credentials",
    sql: `select count(*)::int as n from public.connected_calendars where user_id = '${XTENANT_B}'` },
  { name: "anon_b_guestbook_hidden", as: null, expect: "rows:0", note: "anonymous reads no guestbook rows",
    sql: `select count(*)::int as n from public.guestbook_entries where owner_id = '${XTENANT_B}'` },
  { name: "anon_b_user_hidden", as: null, expect: "rows:0", note: "anonymous reads no user rows",
    sql: `select count(*)::int as n from public.users where id = '${XTENANT_B}'` },
  { name: "anon_b_workspace_hidden", as: null, expect: "rows:0", note: "anonymous reads no workspace rows",
    sql: `select count(*)::int as n from public.workspaces where id = '${XTENANT_WS_B}'` },

  // Cross-tenant writes: update/delete reach zero of B's rows.
  { name: "b_guestbook_update_zero", as: XTENANT_A, expect: "rows:0", note: "A updates none of B's guestbook entries",
    sql: `update public.guestbook_entries set body = 'pwned' where owner_id = '${XTENANT_B}'` },
  { name: "b_guestbook_delete_zero", as: XTENANT_A, expect: "rows:0", note: "A deletes none of B's guestbook entries",
    sql: `delete from public.guestbook_entries where owner_id = '${XTENANT_B}'` },
  { name: "b_user_update_zero", as: XTENANT_A, expect: "rows:0", note: "A updates none of B's user row",
    sql: `update public.users set email = 'pwned@example.test' where id = '${XTENANT_B}'` },
  { name: "b_membership_promote_zero", as: XTENANT_A, expect: "rows:0", note: "A cannot promote anyone in B's workspace",
    sql: `update public.workspace_members set role = 'owner' where workspace_id = '${XTENANT_WS_B}'` },
  { name: "b_membership_delete_zero", as: XTENANT_A, expect: "rows:0", note: "A cannot remove B's workspace members",
    sql: `delete from public.workspace_members where workspace_id = '${XTENANT_WS_B}'` },
  { name: "b_tracked_qr_delete_zero", as: XTENANT_A, expect: "rows:0", note: "A deletes none of B's tracked QRs",
    sql: `delete from public.tracked_qrs where user_id = '${XTENANT_B}'` },
  { name: "anon_b_guestbook_delete_zero", as: null, expect: "rows:0", note: "anonymous deletes no guestbook rows",
    sql: `delete from public.guestbook_entries where owner_id = '${XTENANT_B}'` },

  // Forged inserts / hand-overs: WITH CHECK must refuse (42501).
  { name: "forge_guestbook_as_b", as: XTENANT_A, expect: "42501", note: "A cannot insert a guestbook entry owned by B",
    sql: `insert into public.guestbook_entries (owner_id, author_id, body) values ('${XTENANT_B}', '${XTENANT_B}', 'forged')` },
  { name: "hand_own_guestbook_to_b", as: XTENANT_A, expect: "42501", note: "A cannot hand A's entry to B",
    sql: `update public.guestbook_entries set owner_id = '${XTENANT_B}' where owner_id = '${XTENANT_A}'` },
  { name: "self_join_b_workspace", as: XTENANT_A, expect: "42501", note: "A cannot insert A into B's workspace (F7)",
    sql: `insert into public.workspace_members (workspace_id, user_id, role) values ('${XTENANT_WS_B}', '${XTENANT_A}', 'owner')` },
  { name: "add_b_to_a_workspace_as_b", as: XTENANT_B, expect: "42501", note: "B cannot insert B into A's workspace either (symmetry)",
    sql: `insert into public.workspace_members (workspace_id, user_id, role) values ('${XTENANT_WS_A}', '${XTENANT_B}', 'viewer')` },
  { name: "plant_qr_in_b_workspace", as: XTENANT_A, expect: "42501", note: "A cannot plant a tracked QR in B's workspace (F8a)",
    sql: `insert into public.tracked_qrs (user_id, workspace_id, slug, dashboard_token, target_type, target_url)
          values ('${XTENANT_A}', '${XTENANT_WS_B}', 'xtenant-plant-qr', 'xtenant-plant-token-xxxxxxxxxxxx', 'url', 'https://rout.be')` },
  { name: "move_own_qr_to_b_workspace", as: XTENANT_A, expect: "42501", note: "A cannot move A's QR into B's workspace (F8b)",
    sql: `update public.tracked_qrs set workspace_id = '${XTENANT_WS_B}' where slug = 'xtenant-a-qr'` },
  { name: "forge_calendar_as_b", as: XTENANT_A, expect: "42501", note: "A cannot insert a calendar owned by B",
    sql: `insert into public.connected_calendars (user_id, adapter, credentials_ciphertext, credentials_iv)
          values ('${XTENANT_B}', 'ics', 'forged', 'iv')` },
  { name: "anon_forge_guestbook", as: null, expect: "42501", note: "anonymous cannot insert a guestbook entry for B",
    sql: `insert into public.guestbook_entries (owner_id, author_id, body) values ('${XTENANT_B}', '${XTENANT_B}', 'anon forged')` },

  // Revoked tables stay revoked even with a valid tenant context:
  // vault ciphertext and the enclave are definer-only, never tables.
  { name: "ephemeral_vaults_table_closed", as: XTENANT_A, expect: "42501", note: "rout_app cannot read ephemeral_vaults directly",
    sql: `select count(*)::int as n from public.ephemeral_vaults` },
  { name: "ephemeral_vaults_delete_closed", as: XTENANT_A, expect: "42501", note: "rout_app cannot delete ephemeral_vaults directly",
    sql: `delete from public.ephemeral_vaults` },
  { name: "vault_enclave_table_closed", as: XTENANT_A, expect: "42501", note: "rout_app cannot read vault_enclave.server_keys",
    sql: `select count(*)::int as n from vault_enclave.server_keys` },
  { name: "anon_ephemeral_vaults_closed", as: null, expect: "42501", note: "anonymous context does not reopen ephemeral_vaults",
    sql: `select count(*)::int as n from public.ephemeral_vaults` },

  // Context forgery at the SQL layer: the context is only as good
  // as the server that sets it. These two pin the boundary honestly:
  // a session that can set rout.current_user_id to B *is* B to RLS,
  // which is why contextStatements only ever receives the verified
  // session user id (src/lib/db-context.ts) and why rout_app must
  // never be reachable with attacker-controlled SQL.
  { name: "context_is_the_boundary", as: XTENANT_B, expect: "rows:1", note: "context=B reads B's entry: RLS trusts the server-set context, nothing else",
    sql: `select count(*)::int as n from public.guestbook_entries where owner_id = '${XTENANT_B}'` },
];
