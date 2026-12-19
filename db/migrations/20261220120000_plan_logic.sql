-- Plan changes as one database operation, with a history and matching limits.
--
-- account_plans (previous migration) says who is on Enterprise. This makes
-- changing it a single function so the rules live with the data:
--
--   1. account_plan_events: every plan change, who made it and why.
--   2. set_account_plan(): writes the plan and the history entry, and keeps
--      the account's gateway limits in step - Enterprise lifts a new-account
--      tier to 'raised' (600 calls, 60 dependency checks an hour); going back
--      to Free undoes only a lift the plan made, never one an admin set by hand.
--   3. account_plan(): the plan of one account, 'free' when there is no row.
--   4. mcp_users_public gains `plan`, so the admin page reads it in one go.
--
-- Callable by the server's role only. The web server checks that the caller
-- is an administrator (app_metadata.role = 'admin') before it calls this.

alter table public.account_plans
  add column if not exists raised_by_plan boolean not null default false;

create table if not exists public.account_plan_events (
  id         bigint generated always as identity primary key,
  owner      uuid not null references auth.users (id) on delete cascade,
  plan       text not null check (plan in ('free', 'enterprise')),
  previous   text,
  note       text check (note is null or char_length(note) <= 500),
  changed_by text,
  at         timestamptz not null default now()
);

create index if not exists account_plan_events_owner_idx on public.account_plan_events (owner, at desc);

comment on table public.account_plan_events is
  'Every change of an account''s plan: from what, to what, by whom.';

alter table public.account_plan_events enable row level security;
revoke all on public.account_plan_events from anon, authenticated;

create or replace function public.account_plan(p_owner uuid)
returns text
language sql
stable
set search_path = ''
as $$
  select coalesce((select plan from public.account_plans where owner = p_owner), 'free');
$$;

create or replace function public.set_account_plan(
  p_owner uuid,
  p_plan  text,
  p_note  text default null,
  p_by    text default null
)
returns table (owner uuid, plan text, previous text, tier text, rate_per_hour integer, deps_per_hour integer)
language plpgsql
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_previous text;
  v_raised   boolean;
  v_tier     text;
begin
  if p_plan not in ('free', 'enterprise') then
    raise exception 'plan must be free or enterprise' using errcode = '22023';
  end if;
  if not exists (select 1 from auth.users u where u.id = p_owner) then
    raise exception 'no account with that id' using errcode = 'P0002';
  end if;

  select ap.plan, ap.raised_by_plan into v_previous, v_raised
    from public.account_plans ap where ap.owner = p_owner for update;
  v_previous := coalesce(v_previous, 'free');
  v_raised := coalesce(v_raised, false);

  -- The account's limits row exists once it has used the gateway; make sure
  -- it does, so the lift below has something to lift.
  insert into public.mcp_user_quotas (user_id, email)
    select u.id, u.email from auth.users u where u.id = p_owner
  on conflict (user_id) do nothing;
  select q.tier into v_tier from public.mcp_user_quotas q where q.user_id = p_owner;

  if p_plan = 'enterprise' and v_tier = 'new' then
    perform public.mcp_set_user_tier(p_owner, 'raised');
    v_raised := true;
  elsif p_plan = 'free' and v_raised and v_tier = 'raised' then
    perform public.mcp_set_user_tier(p_owner, 'new');
    v_raised := false;
  elsif p_plan = 'free' then
    v_raised := false;
  end if;

  insert into public.account_plans as ap (owner, plan, note, updated_at, updated_by, raised_by_plan)
  values (p_owner, p_plan, p_note, now(), p_by, v_raised)
  on conflict (owner) do update
    set plan = excluded.plan,
        note = coalesce(excluded.note, ap.note),
        updated_at = now(),
        updated_by = excluded.updated_by,
        raised_by_plan = excluded.raised_by_plan;

  if v_previous is distinct from p_plan then
    insert into public.account_plan_events (owner, plan, previous, note, changed_by)
    values (p_owner, p_plan, v_previous, p_note, p_by);
  end if;

  return query
    select p_owner, p_plan, v_previous, q.tier, q.rate_per_hour, q.deps_per_hour
      from public.mcp_user_quotas q where q.user_id = p_owner;
end;
$$;

revoke all on function public.account_plan(uuid) from public, anon, authenticated;
revoke all on function public.set_account_plan(uuid, text, text, text) from public, anon, authenticated;
grant execute on function public.account_plan(uuid) to service_role;
grant execute on function public.set_account_plan(uuid, text, text, text) to service_role;

-- The admin view, with the plan as its last column (a view can only grow at
-- the end without being dropped).
create or replace view public.mcp_users_public with (security_invoker = true) as
  select q.user_id,
         q.email,
         q.tier,
         q.rate_per_hour,
         q.deps_per_hour,
         q.note,
         q.created_at,
         q.updated_at,
         (select count(*) from public.mcp_calls c
           where c.principal = 'user:' || q.user_id::text
             and c.at >= now() - interval '7 days') as calls_7d,
         q.web_per_hour,
         coalesce(p.plan, 'free') as plan
    from public.mcp_user_quotas q
    left join public.account_plans p on p.owner = q.user_id;
