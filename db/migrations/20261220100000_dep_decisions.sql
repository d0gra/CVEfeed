-- Triage decisions: "not affected", "risk accepted" and the rest, per finding.
--
-- A finding is one advisory on one package in one project. Until now an
-- account could not say anything about one, so the same findings came back on
-- every check and in My dependencies however many times someone had looked at
-- them. A decision records what was concluded, by whom, why, and (for an
-- accepted risk) until when.
--
-- The statuses are OpenVEX's four plus one: not_affected, affected, fixed,
-- under_investigation, and risk_accepted - "affected, and we have chosen to
-- live with it until <date>", which VEX has no word for and every team does.
--
--   1. dep_decisions: the current decision per (owner, project, advisory,
--      package). project '*' is a decision for every project of the account;
--      an exact project row wins over it.
--   2. dep_decision_events: append-only history of every change, so "who
--      accepted this, and when" always has an answer.
--   3. dep_decision_set / dep_decision_clear: write both in one transaction.
--
-- Additive. Nothing existing is changed or read differently.

create table if not exists public.dep_decisions (
  id            uuid primary key default gen_random_uuid(),
  owner         uuid not null references auth.users (id) on delete cascade,
  project       text not null check (char_length(project) between 1 and 200),
  advisory      text not null check (advisory ~ '^[A-Z0-9][A-Z0-9._:-]{2,80}$'),
  ecosystem     text not null check (char_length(ecosystem) between 1 and 40),
  package       text not null check (char_length(package) between 1 and 300),
  status        text not null check (status in ('not_affected', 'affected', 'fixed', 'under_investigation', 'risk_accepted')),
  justification text check (justification is null or justification in (
                  'component_not_present',
                  'vulnerable_code_not_present',
                  'vulnerable_code_not_in_execute_path',
                  'vulnerable_code_cannot_be_controlled_by_adversary',
                  'inline_mitigations_already_exist')),
  note          text check (note is null or char_length(note) <= 2000),
  expires_at    timestamptz,
  decided_by    uuid,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  unique (owner, project, advisory, ecosystem, package),
  -- The rules a decision must meet to mean anything later.
  constraint dep_decisions_not_affected_says_why
    check (status <> 'not_affected' or justification is not null),
  constraint dep_decisions_risk_has_reason_and_end
    check (status <> 'risk_accepted' or (note is not null and char_length(btrim(note)) > 0 and expires_at is not null)),
  constraint dep_decisions_justification_only_for_not_affected
    check (justification is null or status = 'not_affected')
);

create index if not exists dep_decisions_owner_idx on public.dep_decisions (owner, updated_at desc);
create index if not exists dep_decisions_expiring_idx on public.dep_decisions (expires_at) where expires_at is not null;

comment on table public.dep_decisions is
  'Triage decisions on findings (advisory on a package in a project). project ''*'' covers every project of the owner.';

create table if not exists public.dep_decision_events (
  id            bigint generated always as identity primary key,
  decision_id   uuid,
  owner         uuid not null references auth.users (id) on delete cascade,
  project       text not null,
  advisory      text not null,
  ecosystem     text not null,
  package       text not null,
  status        text,              -- null: the decision was cleared
  justification text,
  note          text,
  expires_at    timestamptz,
  actor         uuid,
  at            timestamptz not null default now()
);

create index if not exists dep_decision_events_owner_idx on public.dep_decision_events (owner, advisory, at desc);

comment on table public.dep_decision_events is
  'Every change to a triage decision, append-only. status null means it was cleared.';

-- As dep_scans: only the web server reads these, with the secret key, always
-- filtered by the signed-in owner.
alter table public.dep_decisions enable row level security;
alter table public.dep_decision_events enable row level security;
revoke all on public.dep_decisions from anon, authenticated;
revoke all on public.dep_decision_events from anon, authenticated;

/* ---------- writing, with its history ---------- */

create or replace function public.dep_decision_set(
  p_owner         uuid,
  p_project       text,
  p_advisory      text,
  p_ecosystem     text,
  p_package       text,
  p_status        text,
  p_justification text default null,
  p_note          text default null,
  p_expires_at    timestamptz default null,
  p_actor         uuid default null
)
returns public.dep_decisions
language plpgsql
set search_path = ''
as $$
declare
  v_row public.dep_decisions;
begin
  insert into public.dep_decisions as d
    (owner, project, advisory, ecosystem, package, status, justification, note, expires_at, decided_by)
  values
    (p_owner, p_project, upper(p_advisory), p_ecosystem, p_package, p_status, p_justification, p_note, p_expires_at, p_actor)
  on conflict (owner, project, advisory, ecosystem, package) do update
    set status = excluded.status,
        justification = excluded.justification,
        note = excluded.note,
        expires_at = excluded.expires_at,
        decided_by = excluded.decided_by,
        updated_at = now()
  returning d.* into v_row;

  insert into public.dep_decision_events
    (decision_id, owner, project, advisory, ecosystem, package, status, justification, note, expires_at, actor)
  values
    (v_row.id, p_owner, v_row.project, v_row.advisory, v_row.ecosystem, v_row.package,
     v_row.status, v_row.justification, v_row.note, v_row.expires_at, p_actor);

  return v_row;
end;
$$;

create or replace function public.dep_decision_clear(p_owner uuid, p_id uuid, p_actor uuid default null)
returns boolean
language plpgsql
set search_path = ''
as $$
declare
  v_row public.dep_decisions;
begin
  delete from public.dep_decisions where id = p_id and owner = p_owner returning * into v_row;
  if not found then
    return false;
  end if;
  insert into public.dep_decision_events
    (decision_id, owner, project, advisory, ecosystem, package, status, actor)
  values
    (v_row.id, p_owner, v_row.project, v_row.advisory, v_row.ecosystem, v_row.package, null, p_actor);
  return true;
end;
$$;

revoke all on function public.dep_decision_set(uuid, text, text, text, text, text, text, text, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.dep_decision_clear(uuid, uuid, uuid) from public, anon, authenticated;
