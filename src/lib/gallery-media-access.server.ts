import { sql, withDbContext } from "@/lib/neon";

export type GalleryMediaObject = {
  content_type: string;
  data: string;
  owner_read: boolean;
};

/**
 * Bytes leave the private store only for their owner or while the exact media
 * URL is present in the currently published blocks of a public root profile.
 * Drafts, removed blocks and private profiles never make an object public.
 */
export const GALLERY_MEDIA_QUERY = `
  select g.content_type, g.data,
    coalesce(g.user_id = $2::uuid, false) as owner_read
    from public.gallery_objects g
   where g.path = $1
     and (
       ($2::uuid is not null and g.user_id = $2::uuid)
       or exists (
         select 1 from public.profiles p
          where p.id = g.user_id
            and coalesce(p.verified, false) = true
            and coalesce(p.is_banned, false) = false
            and coalesce(p.is_suspended, false) = false
            and coalesce(p.status, 'active') not in ('frozen', 'banned', 'suspended')
            and coalesce((p.display_prefs->>'publicProfile')::boolean, true)
            and jsonb_path_exists(
              p.blocks,
              'strict $.** ? (@.type() == "string" && (@ == $encoded || @ == $plain))',
              jsonb_build_object('encoded', $3::text, 'plain', $4::text)
            )
       )
     )
   limit 1
`;

export async function readGalleryMedia(path: string, userId: string | null): Promise<GalleryMediaObject | null> {
  const encodedUrl = `/api/public/gallery-media?path=${encodeURIComponent(path)}`;
  const plainUrl = `/api/public/gallery-media?path=${path}`;
  const rows = await withDbContext({ userId, workspaceId: null }, () =>
    sql.query(GALLERY_MEDIA_QUERY, [path, userId, encodedUrl, plainUrl]),
  ) as GalleryMediaObject[];
  return rows[0] ?? null;
}
