-- Alert rules: each signal is configured on its own.
--
-- Until now a channel carried one severity floor and an "only exploitable"
-- switch. Now:
--
--   1. alert_rules: one row per account and signal, holding when it is worth
--      sending (projects, direct only, wait for a fix, severity floor, EPSS
--      threshold, days before an acceptance ends) and whether Slack is
--      mentioned. No row means the server's defaults (src/lib/alerts/rules.js).
--   2. alert_channels.signals: which signals go to that channel. Null means
--      every one.
--   3. alert_settings: pausing an account's alerts without losing which
--      channels were on.
--
-- Additive, and applied BEFORE the server that uses it. min_severity and
-- only_exploited stay on alert_channels so the older server keeps working
-- until then; the new one does not read them.

create table if not exists public.alert_rules (
  owner        uuid not null references auth.users (id) on delete cascade,
  signal       text not null check (signal in ('new_match', 'kev_added', 'exploit_published', 'epss_jump', 'ssvc_active', 'decision_expiring')),
  enabled      boolean not null default true,
  -- Null: every project. Names, as the inventory has them.
  projects     text[] check (projects is null or cardinality(projects) between 1 and 100),
  direct_only  boolean not null default false,
  fix_only     boolean not null default false,
  min_severity text not null default 'none' check (min_severity in ('critical', 'high', 'medium', 'low', 'none')),
  mention      boolean not null default false,
  -- epss_jump only: the score in percent, or the top N percent of all CVEs.
  epss_min     numeric(5, 2) check (epss_min is null or (epss_min > 0 and epss_min <= 100)),
  epss_top     numeric(5, 2) check (epss_top is null or (epss_top > 0 and epss_top <= 100)),
  -- decision_expiring only.
  days_before  smallint check (days_before is null or days_before between 1 and 90),
  -- The EPSS threshold the last run used, so lowering it does not report
  -- every finding that was already above the new one. Written by the run only.
  applied      jsonb,
  updated_at   timestamptz not null default now(),
  primary key (owner, signal),
  check (signal <> 'epss_jump' or epss_min is not null or epss_top is not null)
);

comment on table public.alert_rules is
  'How each alert signal behaves for an account. No row means the server''s defaults.';

create table if not exists public.alert_settings (
  owner      uuid primary key references auth.users (id) on delete cascade,
  paused_at  timestamptz,
  updated_at timestamptz not null default now()
);

comment on table public.alert_settings is
  'Account-wide alert switches. paused_at set means nothing is sent until it is cleared.';

alter table public.alert_channels add column if not exists signals text[]
  check (signals is null or signals <@ array['new_match', 'kev_added', 'exploit_published', 'epss_jump', 'ssvc_active', 'decision_expiring']::text[]);

comment on column public.alert_channels.signals is
  'Signals sent to this channel. Null means all of them; an empty array means none.';
comment on column public.alert_channels.min_severity is 'Superseded by alert_rules; not read.';
comment on column public.alert_channels.only_exploited is 'Superseded by alert_rules; not read.';

-- Only the web server and the refresher read these, with the secret key,
-- always filtered by owner.
alter table public.alert_rules    enable row level security;
alter table public.alert_settings enable row level security;
revoke all on public.alert_rules    from anon, authenticated;
revoke all on public.alert_settings from anon, authenticated;
grant select, insert, update, delete on public.alert_rules    to service_role;
grant select, insert, update, delete on public.alert_settings to service_role;
