-- The GitHub App: installations, the repositories they reach, and scans the
-- app runs itself.
--
--   1. github_installations: one row per install of the app on a GitHub user
--      or organisation. `owner` is the cvefeed account it is linked to, and is
--      empty until someone proves they can see the install (the setup redirect
--      can be forged, so the server checks with the user's own GitHub token
--      before it writes an owner). Once set, an install cannot be moved to
--      another account; uninstalling and installing again is the way.
--   2. github_repos: the repositories an install was given. `enabled` is
--      whether the app scans it, which the plan caps (Free: a few, Enterprise:
--      all). The lockfiles are never kept, only where they were found.
--   3. dep_scans.source gains 'app', for scans the app ran with no CI at all.
--
-- Additive. Nothing here reads or changes an existing row.

/* ---------- installations ---------- */

create table if not exists public.github_installations (
  installation_id bigint primary key,
  owner           uuid references auth.users (id) on delete cascade,
  account_login   text not null check (char_length(account_login) between 1 and 100),
  account_type    text not null check (account_type in ('User', 'Organization', 'Enterprise')),
  repo_selection  text not null default 'selected' check (repo_selection in ('all', 'selected')),
  suspended_at    timestamptz,
  linked_at       timestamptz,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);

comment on table public.github_installations is
  'Installs of the cvefeed GitHub App. owner is set only after the server verified the linking user can see the install.';

create index if not exists github_installations_owner_idx on public.github_installations (owner) where owner is not null;

/* ---------- repositories ---------- */

create table if not exists public.github_repos (
  repo_id         bigint primary key,
  installation_id bigint not null references public.github_installations (installation_id) on delete cascade,
  full_name       text not null check (char_length(full_name) between 3 and 140),
  default_branch  text check (default_branch is null or char_length(default_branch) <= 255),
  private         boolean not null default true,
  -- Whether the app scans it. Repos past the plan's limit are kept, switched off.
  enabled         boolean not null default true,
  -- Where lockfiles were found on the last scan. Paths only, never contents.
  lockfile_paths  text[] not null default '{}',
  last_commit     text check (last_commit is null or last_commit ~ '^[0-9a-f]{7,64}$'),
  last_scan_at    timestamptz,
  last_error      text check (last_error is null or char_length(last_error) <= 300),
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);

comment on table public.github_repos is
  'Repositories a GitHub App install can read. Lockfile paths only; the files themselves are never stored.';

create index if not exists github_repos_installation_idx on public.github_repos (installation_id);

/* ---------- scans the app runs ---------- */

alter table public.dep_scans drop constraint if exists dep_scans_source_check;
alter table public.dep_scans
  add constraint dep_scans_source_check check (source in ('web', 'cli', 'action', 'api', 'app'));

/* ---------- access ---------- */

-- No policies: only the web server reads or writes these, with the secret
-- key, and always filters by the signed-in owner.
alter table public.github_installations enable row level security;
alter table public.github_repos         enable row level security;
revoke all on public.github_installations from anon, authenticated;
revoke all on public.github_repos         from anon, authenticated;
