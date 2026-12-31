import { sql, withDbContext } from "@/shared/platform/neon";
import { localGridMediaPath } from "@/lib/omni-media";

export type GalleryMediaObject = {
  content_type: string;
  data: string;
  owner_read: boolean;
};

type GalleryMediaCandidate = GalleryMediaObject & { blocks: unknown };

/** Finds exact gallery URLs in block JSON, including JSON encoded in block values. */
export function galleryMediaReferenced(blocks: unknown, path: string): boolean {
  let budget = 5000;
  const visit = (value: unknown, depth: number): boolean => {
    if (depth > 20 || budget-- <= 0) return false;
    if (typeof value === "string") {
      if (localGridMediaPath(value) === path) return true;
      const trimmed = value.trim();
      if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;
      try { return visit(JSON.parse(trimmed), depth + 1); } catch { return false; }
    }
    if (Array.isArray(value)) return value.some((item) => visit(item, depth + 1));
    if (value && typeof value === "object") return Object.values(value).some((item) => visit(item, depth + 1));
    return false;
  };
  return visit(blocks, 0);
}

/**
 * Bytes leave the private store only for their owner or while the exact media
 * URL is present in the currently published blocks of a public root or alias profile.
 * Drafts, removed blocks and private profiles never make an object public.
 */
export const GALLERY_MEDIA_QUERY = `
  select g.content_type, g.data, jsonb_build_array(p.blocks, a.blocks) as blocks,
    coalesce(g.user_id = $2::uuid, false) as owner_read
    from public.gallery_objects g
    left join public.profiles p
      on p.id = g.user_id
     and coalesce(p.verified, false) = true
     and coalesce(p.is_banned, false) = false
     and coalesce(p.is_suspended, false) = false
     and coalesce(p.status, 'active') not in ('frozen', 'banned', 'suspended')
     and coalesce((p.display_prefs->>'publicProfile')::boolean, true)
    left join public.alias_profiles a
      on a.user_id = g.user_id
     and a.enabled = true
     and coalesce((a.display_prefs->>'publicProfile')::boolean, true)
     and exists (
       select 1 from public.profiles ap
        where ap.id = a.user_id
          and coalesce(ap.is_banned, false) = false
          and coalesce(ap.is_suspended, false) = false
          and coalesce(ap.status, 'active') not in ('frozen', 'banned', 'suspended')
     )
   where g.path = $1
     and (($2::uuid is not null and g.user_id = $2::uuid) or p.id is not null or a.user_id is not null)
   limit 1
`;

export async function readGalleryMedia(path: string, userId: string | null): Promise<GalleryMediaObject | null> {
  const rows = await withDbContext({ userId, workspaceId: null }, () =>
    sql.query(GALLERY_MEDIA_QUERY, [path, userId]),
  ) as GalleryMediaCandidate[];
  const row = rows.find((candidate) => candidate.owner_read) ??
    rows.find((candidate) => galleryMediaReferenced(candidate.blocks, path));
  if (!row) return null;
  return { content_type: row.content_type, data: row.data, owner_read: row.owner_read };
}
