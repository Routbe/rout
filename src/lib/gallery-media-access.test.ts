// @vitest-environment node
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GALLERY_MEDIA_QUERY, galleryMediaReferenced } from "./gallery-media-access.server";

const db = new PGlite();
const owner = "11111111-1111-4111-8111-111111111111";
const other = "22222222-2222-4222-8222-222222222222";
const privatePath = `${owner}/gallery-private.webp`;
const publishedPath = `${owner}/gallery-published.webp`;
const removedPath = `${owner}/gallery-removed.webp`;
const hiddenPath = `${other}/gallery-hidden.webp`;
const aliasPath = `${other}/gallery-alias.webp`;

async function readable(path: string, userId: string | null) {
  const result = await db.query<{ owner_read: boolean; blocks: unknown }>(GALLERY_MEDIA_QUERY, [path, userId]);
  return result.rows.filter((row) => row.owner_read || galleryMediaReferenced(row.blocks, path));
}

beforeAll(async () => {
  await db.exec(`
    create table public.gallery_objects(path text primary key, user_id uuid not null, content_type text not null, data text not null);
    create table public.profiles(
      id uuid primary key, verified boolean, is_banned boolean, is_suspended boolean,
      status text, display_prefs jsonb, blocks jsonb
    );
    create table public.alias_profiles(user_id uuid, enabled boolean, display_prefs jsonb, blocks jsonb);
    insert into public.gallery_objects values
      ('${privatePath}', '${owner}', 'image/webp', 'cHJpdmF0ZQ=='),
      ('${publishedPath}', '${owner}', 'image/webp', 'cHVibGlj'),
      ('${removedPath}', '${owner}', 'image/webp', 'cmVtb3ZlZA=='),
      ('${hiddenPath}', '${other}', 'image/webp', 'aGlkZGVu'),
      ('${aliasPath}', '${other}', 'image/webp', 'YWxpYXM=');
    insert into public.profiles values
      ('${owner}', true, false, false, 'active', '{"publicProfile":true}',
       '{"blocks":[{"kind":"social_grid","value":"{\\"items\\":[{\\"mediaUrl\\":\\"/api/public/gallery-media?path=${owner}%2Fgallery-published.webp\\"}]}"}]}'),
      ('${other}', true, false, false, 'active', '{"publicProfile":false}',
       '[{"mediaUrl":"/api/public/gallery-media?path=${other}%2Fgallery-hidden.webp"}]');
    insert into public.alias_profiles values
      ('${other}', true, '{"publicProfile":true}',
       '[{"mediaUrl":"/api/public/gallery-media?path=${other}%2Fgallery-alias.webp"}]');
  `);
}, 30000);

afterAll(() => db.close());

describe("gallery media publication boundary", () => {
  it("never serves an unpublished photo anonymously", async () => {
    expect(await readable(privatePath, null)).toHaveLength(0);
  });

  it("serves an exact photo reference from published public blocks", async () => {
    expect(await readable(publishedPath, null)).toHaveLength(1);
  });

  it("stops serving a photo removed from the published blocks", async () => {
    expect(await readable(removedPath, null)).toHaveLength(0);
  });

  it("stops serving published media when its profile becomes private", async () => {
    expect(await readable(hiddenPath, null)).toHaveLength(0);
  });

  it("keeps exact media on an enabled public alias available without opening other photos", async () => {
    expect(await readable(aliasPath, null)).toHaveLength(1);
    expect(await readable(hiddenPath, null)).toHaveLength(0);
  });

  it("keeps private media available to its owner only", async () => {
    expect(await readable(privatePath, owner)).toHaveLength(1);
    expect(await readable(privatePath, other)).toHaveLength(0);
  });
});
