-- 0002_sync_pipeline.sql
-- Operational tables for the Launch Library 2 sync engine and GDPR deletion receipts.
-- These tables are strictly backend-only (service_role / postgres); anon and authenticated
-- users have zero access.

-- 1. Logbook of every sync run
create table public.sync_runs (
  id uuid primary key default gen_random_uuid(),
  source text not null,
  status text not null check (status in ('running', 'succeeded', 'failed', 'skipped_locked')),
  started_at timestamptz not null default now(),
  finished_at timestamptz,
  duration_ms integer check (duration_ms is null or duration_ms >= 0),
  fetched_count integer not null default 0,
  inserted_count integer not null default 0,
  updated_count integer not null default 0,
  unchanged_count integer not null default 0,
  quarantined_count integer not null default 0,
  deactivated_count integer not null default 0,
  error_message text
);

-- 2. Quarantine holding table for malformed external records so bad rows never crash a sync
create table public.sync_quarantine (
  id uuid primary key default gen_random_uuid(),
  sync_run_id uuid not null references public.sync_runs(id) on delete cascade,
  source text not null,
  external_launch_id text,
  error_reason text not null,
  raw_payload jsonb not null,
  quarantined_at timestamptz not null default now()
);

-- 3. Anonymous proof-of-erasure receipts (stores SHA-256 hash only; never stores email/name/phone)
create table public.deletion_receipts (
  id uuid primary key default gen_random_uuid(),
  user_id_hash text not null,
  requested_at timestamptz not null default now(),
  completed_at timestamptz not null default now(),
  deleted_counts jsonb not null default '{}'::jsonb
);
