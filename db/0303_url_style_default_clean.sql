-- 0303: the main profile URL is without @ by default (owner decision 2026-11-22).
--
-- 1. New profiles get url_style 'clean' (rout.be/<handle>; unverified members are
--    folded back to rout.be/u/<handle> by the app). The old default was 'u_at'.
-- 2. 'u_at' was only ever this column default: the app writes 'clean', 'clean_at'
--    (the binary @ choice) or 'u'. Rows still on 'u_at' made no choice and move to
--    'clean'.
-- 3. The owner also moved the explicit 'clean_at' choices to 'clean' (owner decision
--    2026-11-22, GO for exactly the two profiles that held it at rollout); members can
--    choose the @ address again in the Studio.
--
-- The app already reads a stored 'u_at' as 'clean' (storedUrlStyle in
-- src/lib/profile-url.ts), so this migration changes no page; it only aligns the data.
-- Rollback: alter column url_style set default 'u_at'; the moved rows were 17 'u_at' and 2 'clean_at'.

alter table public.profiles alter column url_style set default 'clean';

update public.profiles set url_style = 'clean' where url_style in ('u_at', 'clean_at');
