-- LogSentinel AI scan history (optional Supabase persistence)
create table if not exists public.scans (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  source text not null,
  summary jsonb not null,
  flagged jsonb not null
);

alter table public.scans enable row level security;

-- Demo policies for the anon key. Tighten (per-user auth) before storing real data.
create policy "scans_select" on public.scans for select using (true);
create policy "scans_insert" on public.scans for insert with check (true);
create policy "scans_delete" on public.scans for delete using (true);

-- Live ingestion feed (POST/GET /api/ingest). DEMO-GRADE: the anon key can insert and read
-- every row and nothing else (no update/delete). Add per-tenant auth before real data.
create table if not exists public.ingest_events (
  seq bigint generated always as identity primary key,
  received_at timestamptz not null default now(),
  source text not null,
  event jsonb not null
);

alter table public.ingest_events enable row level security;

create policy "ingest_events_select" on public.ingest_events for select using (true);
create policy "ingest_events_insert" on public.ingest_events for insert with check (true);
