-- =====================================================================
-- 004 – "Delete my account"
-- Run once in Supabase → SQL Editor. Safe to run more than once.
--
-- What happens when a user deletes their account:
--   • Projects where they are the only member are deleted, with their tasks.
--   • Shared projects stay with the partners. If the user was the only owner,
--     the partner who joined first becomes owner.
--   • Tasks they created stay (creator shown as empty); tasks assigned to
--     them become unassigned.
--   • Their login, profile (email, name, photo) and memberships are deleted.
-- =====================================================================
create or replace function public.delete_my_account()
returns void language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'not signed in'; end if;

  -- 1) Projects nobody else is in: delete (tasks, buckets, checklist cascade)
  delete from projects p
   where (p.created_by = me
          or exists (select 1 from project_members m where m.project_id = p.id and m.user_id = me))
     and not exists (select 1 from project_members m where m.project_id = p.id and m.user_id <> me);

  -- 2) Shared projects where I'm the only owner: the earliest partner becomes owner
  update project_members pm set role = 'owner'
    from (select distinct on (o.project_id) o.project_id, o.user_id
            from project_members o
           where o.user_id <> me
             and exists (select 1 from project_members x
                          where x.project_id = o.project_id and x.user_id = me and x.role = 'owner')
             and not exists (select 1 from project_members x
                              where x.project_id = o.project_id and x.user_id <> me and x.role = 'owner')
           order by o.project_id, o.joined_at) heir
   where pm.project_id = heir.project_id and pm.user_id = heir.user_id;

  -- 3) Hand "created by" of shared projects to a remaining owner/member
  update projects p
     set created_by = (select m.user_id from project_members m
                        where m.project_id = p.id and m.user_id <> me
                        order by (m.role = 'owner') desc, m.joined_at
                        limit 1)
   where p.created_by = me;

  -- 4) Keep tasks and invites, drop the link to me
  update tasks set created_by = null where created_by = me;
  update project_invites set invited_by = null where invited_by = me;

  -- 5) Delete the login; profile, memberships and assignments follow by cascade
  delete from auth.users where id = me;
end $$;

revoke execute on function public.delete_my_account() from public, anon;
grant  execute on function public.delete_my_account() to authenticated;
