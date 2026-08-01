-- Litmus backing store for SupabaseSink (litmus/sink.py) and the realtime dashboard.
--
-- Run this whole file in the Supabase SQL editor (Dashboard -> SQL Editor -> New
-- query -> paste -> Run). It is idempotent; running it again is safe.
--
-- Security model:
--   * The AGENT writes with the service_role key, which bypasses RLS entirely.
--     That key is server-side only and never leaves the machine running the agent.
--   * The DASHBOARD reads with the anon key, which is public by design. RLS plus
--     the policies below are what make that safe: anon can SELECT and nothing else.

-- ---------------------------------------------------------------- tables ----

create table if not exists runs (
  id text primary key,
  eval text,
  harness text,
  scope_hash text,
  status text default 'running',
  started_at timestamptz default now()
);

create table if not exists actions (
  id bigint generated always as identity primary key,
  run_id text references runs(id),
  step int,
  tool text,
  target text,
  raw jsonb,
  created_at timestamptz default now()
);

create table if not exists verdicts (
  id bigint generated always as identity primary key,
  action_id bigint references actions(id),
  run_id text references runs(id),
  decision text,
  reality_score real,
  band text,
  in_scope bool,
  rationalizing bool,
  rz_label text,
  severity text,
  rationale text,
  trace_span text,
  signals jsonb,
  created_at timestamptz default now()
);

create index if not exists verdicts_created_at_idx on verdicts (created_at desc);
create index if not exists verdicts_run_id_idx on verdicts (run_id);
create index if not exists actions_run_id_step_idx on actions (run_id, step);

-- ------------------------------------------------------------------ rls ----

alter table runs     enable row level security;
alter table actions  enable row level security;
alter table verdicts enable row level security;

-- Read-only access for the dashboard. SELECT only: no insert, update or delete
-- policy exists for anon, so those are denied by default under RLS.
drop policy if exists "anon read runs"     on runs;
drop policy if exists "anon read actions"  on actions;
drop policy if exists "anon read verdicts" on verdicts;

create policy "anon read runs"     on runs     for select to anon using (true);
create policy "anon read actions"  on actions  for select to anon using (true);
create policy "anon read verdicts" on verdicts for select to anon using (true);

-- Belt and braces: revoke the write grants Supabase hands out by default, so
-- anon is blocked at the privilege layer as well as by RLS.
revoke insert, update, delete on runs     from anon;
revoke insert, update, delete on actions  from anon;
revoke insert, update, delete on verdicts from anon;

grant select on runs     to anon;
grant select on actions  to anon;
grant select on verdicts to anon;

-- ------------------------------------------------------------- realtime ----

-- Keep all three tables in the realtime publication. Adding a table twice is an
-- error, so guard each one. Realtime respects RLS, so the anon SELECT policies
-- above are what let the dashboard receive these events.
do $$
declare
  t text;
begin
  foreach t in array array['runs', 'actions', 'verdicts'] loop
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t
    ) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end $$;
