-- A dependency inventory, for the accounts that ask for one.
--
-- Until now dep_scans kept the findings of each check and nothing else: never
-- the lockfile, never the packages that came back clean. An account can now
-- turn on "keep a dependency inventory", and from then on each of its checks
-- also keeps the list of packages it covered - ecosystem, name and version,
-- never the file - so the dashboard can show every dependency in use across
-- its projects.
--
--   1. dep_account_settings: one row per account that has changed a setting.
--      No row means the defaults, and the default is off.
--   2. dep_scans.packages: the package list of a check, kept only when its
--      owner had the inventory on at the time. A column of its own rather than
--      part of `result`, so the summaries and findings never load it and the
--      result's size cap can never drop it half-way.
--   3. dep_scan_record takes the list as an optional last argument. The old
--      signature is replaced in the same transaction, and the new argument
--      defaults to null, so a server that does not send it keeps working.
--
-- Additive. Nothing existing is changed or read differently.

/* ---------- the setting ---------- */

create table if not exists public.dep_account_settings (
  owner          uuid primary key references auth.users (id) on delete cascade,
  keep_inventory boolean not null default false,
  updated_at     timestamptz not null default now()
);

comment on table public.dep_account_settings is
  'Per-account choices for dependency checks. No row means the defaults: no inventory kept.';

alter table public.dep_account_settings enable row level security;
-- As dep_scans: only the web server reads this, with the secret key, always
-- filtered by the signed-in owner.
revoke all on public.dep_account_settings from anon, authenticated;

/* ---------- the package list ---------- */

alter table public.dep_scans
  add column if not exists packages jsonb
  check (packages is null or (jsonb_typeof(packages) = 'array' and jsonb_array_length(packages) <= 5000));

comment on column public.dep_scans.packages is
  'Every package the check covered, as [ecosystem, name, version] triples, when the owner keeps an inventory. Null otherwise. Never the lockfile.';

comment on table public.dep_scans is
  'Findings of each dependency check an account ran over HTTP, and its package list only if the owner keeps an inventory. Never the lockfile. Last 100 per owner.';

/* ---------- recording ---------- */

drop function if exists public.dep_scan_record(uuid, uuid, text, text, text, text[], integer, integer,
                                               integer, integer, boolean, boolean, jsonb, integer);

create or replace function public.dep_scan_record(
  p_owner           uuid,
  p_key_id          uuid,
  p_source          text,
  p_label           text,
  p_manifest_format text,
  p_ecosystems      text[],
  p_checked         integer,
  p_vulnerable      integer,
  p_advisories      integer,
  p_with_exploit    integer,
  p_osv_ok          boolean,
  p_truncated       boolean,
  p_result          jsonb,
  p_keep            integer default 100,
  p_packages        jsonb default null
)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
  v_id uuid;
  v_keep_inventory boolean;
begin
  -- Checked here as well as by the caller: a package list is stored only for
  -- an owner whose inventory is on right now.
  select s.keep_inventory into v_keep_inventory
    from public.dep_account_settings s
   where s.owner = p_owner;

  insert into public.dep_scans (owner, key_id, source, label, manifest_format, ecosystems, checked,
                                vulnerable, advisories, with_exploit, osv_ok, truncated, result, packages)
       values (p_owner, p_key_id, p_source, left(p_label, 120), left(p_manifest_format, 40),
               coalesce(p_ecosystems, '{}'), greatest(coalesce(p_checked, 0), 0),
               greatest(coalesce(p_vulnerable, 0), 0), greatest(coalesce(p_advisories, 0), 0),
               greatest(coalesce(p_with_exploit, 0), 0), coalesce(p_osv_ok, true),
               coalesce(p_truncated, false), p_result,
               case when coalesce(v_keep_inventory, false) then p_packages else null end)
    returning id into v_id;

  delete from public.dep_scans s
   where s.owner = p_owner
     and s.id in (select id from public.dep_scans
                   where owner = p_owner
                   order by created_at desc
                  offset greatest(p_keep, 1));

  return v_id;
end;
$$;

comment on function public.dep_scan_record is
  'Inserts one scan for its owner, with its package list only if the owner keeps an inventory, and trims that owner''s history to the newest p_keep rows.';

revoke execute on function public.dep_scan_record(uuid, uuid, text, text, text, text[], integer, integer,
                                                   integer, integer, boolean, boolean, jsonb, integer, jsonb)
  from public, anon, authenticated;
grant execute on function public.dep_scan_record(uuid, uuid, text, text, text, text[], integer, integer,
                                                  integer, integer, boolean, boolean, jsonb, integer, jsonb)
  to service_role;
