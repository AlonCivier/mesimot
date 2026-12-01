-- =====================================================================
-- 003 – Security fixes (security check, 2026-12-01)
-- Run once in Supabase → SQL Editor. Safe to run more than once.
-- Changes permissions and one function only; no data is changed or deleted.
-- =====================================================================

-- 1) Profiles: a user may change only their own display name.
--    Email comes from Supabase Auth (verified) and avatar from Google login,
--    both written by the security-definer trigger, not by the browser.
--    Before: anyone could set their profile email to someone else's address
--    and receive invites meant for that person.
revoke update on public.profiles from anon, authenticated;
grant  update (full_name) on public.profiles to authenticated;

-- 2) Projects: members may edit name / description / color / archive,
--    but not who created the project (created_by grants read access).
revoke update on public.projects from anon, authenticated;
grant  update (name, description, color, archived) on public.projects to authenticated;

-- 3) Members: owners may change a member's role, but not swap the person
--    or move the membership to another project.
revoke update on public.project_members from anon, authenticated;
grant  update (role) on public.project_members to authenticated;

-- 4) Colors must be #hex. "not valid" = enforced for new and edited rows,
--    existing rows are left as they are.
alter table public.projects drop constraint if exists projects_color_hex;
alter table public.projects add constraint projects_color_hex
  check (color ~* '^#[0-9a-f]{3,8}$') not valid;

alter table public.project_fields drop constraint if exists project_fields_colors_hex;
alter table public.project_fields add constraint project_fields_colors_hex
  check (not jsonb_path_exists(options,
    '$[*] ? (exists(@.color) && !(@.color like_regex "^#[0-9a-fA-F]{3,8}$"))')) not valid;

-- 5) Invites: always store a pending invite and give the same answer,
--    so inviting does not reveal whether an email has an account, and
--    nobody is added to a project before they open the app themselves
--    (claim_invites runs on every app load).
create or replace function public.invite_member(p_project uuid, p_email text, p_role text default 'member')
returns text language plpgsql security definer set search_path = public as $$
begin
  if not is_owner(p_project) then raise exception 'only project owners can invite'; end if;
  if p_role not in ('owner', 'member') then raise exception 'invalid role'; end if;
  if coalesce(trim(p_email), '') !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'invalid email'; end if;
  insert into project_invites (project_id, email, role)
  values (p_project, lower(trim(p_email)), p_role)
  on conflict (project_id, email) do nothing;
  return 'invited';
end $$;
