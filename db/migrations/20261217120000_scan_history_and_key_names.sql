-- Scan history, and keys that have real names.
--
--   1. dep_scans keeps the findings of every dependency check an account runs
--      over HTTP - from the website, the CLI or the GitHub Action - so the
--      portal can show previous scans. It keeps findings only: never the
--      lockfile, and never the list of packages that came back clean. A
--      lockfile names a company's private dependencies; the findings are what
--      the owner came for and are theirs alone.
--   2. A key's name is unique among its owner's active keys, so "my key",
--      "my key" and "my key" can no longer be told apart only by a prefix.
--
-- Additive except for one data fix: active keys that already share a name are
-- renamed "<name> (2)", "<name> (3)" in creation order so the index can be
-- built. Nothing is revoked and no key stops working.

/* ---------- scan history ---------- */

create table if not exists public.dep_scans (
  id             uuid primary key default gen_random_uuid(),
  owner          uuid not null references auth.users (id) on delete cascade,
  -- Which key ran it, when a key did. Kept when the key is revoked so the
  -- history still says "ci runner"; cleared only if the row itself goes.
  key_id         uuid references public.mcp_keys (id) on delete set null,
  source         text not null check (source in ('web', 'cli', 'action', 'api')),
  label          text check (label is null or char_length(label) <= 120),
  manifest_format text check (manifest_format is null or char_length(manifest_format) <= 40),
  ecosystems     text[] not null default '{}',
  checked        integer not null default 0 check (checked >= 0),
  vulnerable     integer not null default 0 check (vulnerable >= 0),
  advisories     integer not null default 0 check (advisories >= 0),
  with_exploit   integer not null default 0 check (with_exploit >= 0),
  -- False when the advisory source could not be reached: such a scan is
  -- incomplete, and the history must never show it as clean.
  osv_ok         boolean not null default true,
  -- True when the per-package detail was dropped to keep the row bounded.
  truncated      boolean not null default false,
  result         jsonb not null,
  created_at     timestamptz not null default now()
);

comment on table public.dep_scans is
  'Findings of each dependency check an account ran over HTTP. Never the lockfile, never the clean packages. Last 100 per owner.';

create index if not exists dep_scans_owner_created_idx on public.dep_scans (owner, created_at desc);

alter table public.dep_scans enable row level security;
-- No policies: only the web server reads this, with the secret key, and it
-- always filters by the signed-in owner. RLS on with no policy denies every
-- client role, so the Data API cannot be used to read someone else's scans.
revoke all on public.dep_scans from anon, authenticated;

/**
 * Record one scan and keep the owner's history bounded, in one round trip.
 * Returns the new row's id so the caller can link straight to it.
 */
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
  p_keep            integer default 100
)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
  v_id uuid;
begin
  insert into public.dep_scans (owner, key_id, source, label, manifest_format, ecosystems, checked,
                                vulnerable, advisories, with_exploit, osv_ok, truncated, result)
       values (p_owner, p_key_id, p_source, left(p_label, 120), left(p_manifest_format, 40),
               coalesce(p_ecosystems, '{}'), greatest(coalesce(p_checked, 0), 0),
               greatest(coalesce(p_vulnerable, 0), 0), greatest(coalesce(p_advisories, 0), 0),
               greatest(coalesce(p_with_exploit, 0), 0), coalesce(p_osv_ok, true),
               coalesce(p_truncated, false), p_result)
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
  'Inserts one scan for its owner and trims that owner''s history to the newest p_keep rows.';

/* ---------- key names ---------- */

-- Existing duplicates first, or the index below cannot be built.
with ranked as (
  select id,
         row_number() over (partition by owner, lower(label) order by created_at, id) as rn
    from public.mcp_keys
   where disabled_at is null
     and owner is not null
)
update public.mcp_keys k
   set label = left(k.label, 72) || ' (' || r.rn || ')'
  from ranked r
 where k.id = r.id
   and r.rn > 1;

create unique index if not exists mcp_keys_owner_active_label_idx
  on public.mcp_keys (owner, lower(label))
  where disabled_at is null and owner is not null;

comment on index public.mcp_keys_owner_active_label_idx is
  'One active key per name per owner, case-insensitive. Revoked keys free their name.';

/* ---------- grants ---------- */

revoke execute on function public.dep_scan_record(uuid, uuid, text, text, text, text[], integer, integer,
                                                   integer, integer, boolean, boolean, jsonb, integer)
  from public, anon, authenticated;
grant execute on function public.dep_scan_record(uuid, uuid, text, text, text, text[], integer, integer,
                                                  integer, integer, boolean, boolean, jsonb, integer)
  to service_role;
