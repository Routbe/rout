// @vitest-environment node
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TRACKED_QR_EXPORT_QUERY } from "./my-data.server";

const db = new PGlite();
const member = "11111111-1111-4111-8111-111111111111";
const activeWorkspace = "22222222-2222-4222-8222-222222222222";
const formerWorkspace = "33333333-3333-4333-8333-333333333333";

beforeAll(async () => {
  await db.exec(`
    create table public.workspace_members(workspace_id uuid, user_id uuid, role text);
    create table public.tracked_qrs(id text, user_id uuid, workspace_id uuid, dashboard_token text, target_url text);
    insert into public.workspace_members values('${activeWorkspace}', '${member}', 'editor');
    insert into public.tracked_qrs values
      ('personal', '${member}', null, 'personal-secret', 'https://example.com/personal'),
      ('active', '${member}', '${activeWorkspace}', 'active-secret', 'https://example.com/active'),
      ('removed', '${member}', '${formerWorkspace}', 'removed-secret', 'https://example.com/removed');
  `);
}, 30000);

afterAll(() => db.close());

describe("account export workspace QR access", () => {
  it("exports personal links and only currently joined workspace links", async () => {
    const result = await db.query<{ id: string }>(TRACKED_QR_EXPORT_QUERY, [member, member]);
    expect(result.rows.map((row) => row.id).sort()).toEqual(["active", "personal"]);
  });

  it("omits all workspace links after the final membership is removed", async () => {
    await db.query("delete from public.workspace_members where user_id = $1", [member]);
    const result = await db.query<{ id: string }>(TRACKED_QR_EXPORT_QUERY, [member, member]);
    expect(result.rows.map((row) => row.id)).toEqual(["personal"]);
  });
});
