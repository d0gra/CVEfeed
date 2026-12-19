-- Every account on the admin page, from the moment it signs up.
--
-- The admin page lists mcp_user_quotas, and a row there used to appear only
-- when an account first called the MCP gateway (mcp_user_quota provisions it
-- on first sight). An account that only used the website never got one, so it
-- was missing from the list and could not be moved to Enterprise.
--
--   1. Backfill a row, at the new-account defaults, for every existing account.
--   2. A trigger adds one for each new sign-up. It inserts the defaults only,
--      so it changes nobody's limits, and on conflict it does nothing.

insert into public.mcp_user_quotas (user_id, email)
select u.id, u.email from auth.users u
on conflict (user_id) do nothing;

create or replace function public.mcp_quota_row_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.mcp_user_quotas (user_id, email)
  values (new.id, new.email)
  on conflict (user_id) do nothing;
  return new;
end;
$$;

revoke all on function public.mcp_quota_row_for_new_user() from public, anon, authenticated;

drop trigger if exists mcp_quota_row_for_new_user on auth.users;
create trigger mcp_quota_row_for_new_user
  after insert on auth.users
  for each row execute function public.mcp_quota_row_for_new_user();
