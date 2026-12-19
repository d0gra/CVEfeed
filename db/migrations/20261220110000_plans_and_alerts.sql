-- Enterprise plan, and alerts on what affects an account's own packages.
--
--   1. account_plans: which accounts are on Enterprise. No row means Free.
--      Set by an admin only; nothing an account can write reaches it.
--   2. alert_channels: where an Enterprise account wants to hear about new
--      findings - a signed webhook, Slack or Microsoft Teams. The URL is a
--      secret (anyone holding a Slack webhook URL can post to that channel),
--      so it is stored encrypted by the server and never sent back whole.
--   3. alert_seen: every signal already reported, per finding. A signal
--      fires once; the first run for an account fills this without sending,
--      so turning alerts on never floods a channel with old findings.
--   4. alert_deliveries: what was sent where and how it went, 30 days.
--
-- Additive. Nothing existing is changed or read differently.

create table if not exists public.account_plans (
  owner      uuid primary key references auth.users (id) on delete cascade,
  plan       text not null default 'free' check (plan in ('free', 'enterprise')),
  note       text check (note is null or char_length(note) <= 500),
  updated_at timestamptz not null default now(),
  updated_by text
);

comment on table public.account_plans is
  'Paid plan per account. No row means Free. Written only by the server on an admin''s request.';

create table if not exists public.alert_channels (
  id             uuid primary key default gen_random_uuid(),
  owner          uuid not null references auth.users (id) on delete cascade,
  kind           text not null check (kind in ('webhook', 'slack', 'teams')),
  name           text not null check (char_length(name) between 1 and 80),
  -- AES-256-GCM by the server (ALERT_SECRET_KEY), base64 iv.tag.ciphertext.
  url_enc        text not null check (char_length(url_enc) <= 4000),
  -- The host and the last few characters, so the page can show which one it is.
  url_hint       text not null check (char_length(url_hint) <= 200),
  -- Webhooks only: the HMAC secret, encrypted the same way.
  secret_enc     text check (secret_enc is null or char_length(secret_enc) <= 400),
  enabled        boolean not null default true,
  min_severity   text not null default 'high' check (min_severity in ('critical', 'high', 'medium', 'low', 'none')),
  only_exploited boolean not null default false,
  failures       integer not null default 0,
  last_ok_at     timestamptz,
  last_error     text check (last_error is null or char_length(last_error) <= 500),
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);

create index if not exists alert_channels_owner_idx on public.alert_channels (owner);

comment on table public.alert_channels is
  'Where an Enterprise account is alerted. url_enc and secret_enc are encrypted by the server; never return them.';

create table if not exists public.alert_seen (
  owner      uuid not null references auth.users (id) on delete cascade,
  project    text not null,
  advisory   text not null,
  ecosystem  text not null,
  package    text not null,
  signal     text not null check (signal in ('new_match', 'kev_added', 'exploit_published', 'epss_jump', 'ssvc_active', 'decision_expiring')),
  first_seen timestamptz not null default now(),
  primary key (owner, project, advisory, ecosystem, package, signal)
);

comment on table public.alert_seen is
  'Signals already reported per finding, so each fires once. Seeded silently on an account''s first run.';

create table if not exists public.alert_deliveries (
  id           bigint generated always as identity primary key,
  channel_id   uuid references public.alert_channels (id) on delete cascade,
  owner        uuid not null references auth.users (id) on delete cascade,
  events       integer not null default 0,
  test         boolean not null default false,
  ok           boolean not null,
  http_status  integer,
  error        text check (error is null or char_length(error) <= 500),
  attempts     integer not null default 1,
  at           timestamptz not null default now()
);

create index if not exists alert_deliveries_owner_idx on public.alert_deliveries (owner, at desc);
create index if not exists alert_deliveries_at_idx on public.alert_deliveries (at);

-- Only the web server and the refresher read these, with the secret key,
-- always filtered by owner.
alter table public.account_plans    enable row level security;
alter table public.alert_channels   enable row level security;
alter table public.alert_seen       enable row level security;
alter table public.alert_deliveries enable row level security;
revoke all on public.account_plans    from anon, authenticated;
revoke all on public.alert_channels   from anon, authenticated;
revoke all on public.alert_seen       from anon, authenticated;
revoke all on public.alert_deliveries from anon, authenticated;

-- Thirty days of delivery history is enough to debug a channel.
do $cron$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.unschedule(jobid) from cron.job where jobname = 'alert_deliveries_prune';
    perform cron.schedule('alert_deliveries_prune', '17 3 * * *',
      $$delete from public.alert_deliveries where at < now() - interval '30 days'$$);
  end if;
end
$cron$;
