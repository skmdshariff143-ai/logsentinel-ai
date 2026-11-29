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

-- Optional analyst investigation state (status, disposition, note, brief)
create table if not exists public.investigations (
  case_key text primary key,
  status text not null default 'New',
  disposition text not null default 'Unreviewed',
  note text not null default '',
  brief jsonb,
  updated_at timestamptz not null default now()
);

alter table public.investigations enable row level security;
create policy "investigations_select" on public.investigations for select using (true);
create policy "investigations_upsert" on public.investigations for insert with check (true);
create policy "investigations_update" on public.investigations for update using (true);
