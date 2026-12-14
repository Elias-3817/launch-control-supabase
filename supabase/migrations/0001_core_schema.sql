-- 0001_core_schema.sql
-- Core domain tables for Launch Control:
--   profiles, agencies, launches, user_watchlists, user_alert_rules, consent_records

-- Shared trigger helper to keep updated_at accurate on row updates.
create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := pg_catalog.now();
  return new;
end;
$$;

-- 1. User profiles (1-to-1 with Supabase auth.users)
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  email text,
  phone text,
  timezone text not null default 'UTC',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_profiles_updated_at
  before update on public.profiles
  for each row execute function public.set_updated_at();

-- Automatically provision a public.profiles row whenever a new auth user signs up.
-- Hardened SECURITY DEFINER with empty search_path.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name, email)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'display_name', ''),
    new.email
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 2. Space agencies / launch service providers (read-only catalog for app users)
create table public.agencies (
  id bigint generated always as identity primary key,
  external_agency_id integer not null unique,
  name text not null,
  abbrev text,
  agency_type text,
  country_code text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_agencies_updated_at
  before update on public.agencies
  for each row execute function public.set_updated_at();

-- 3. Upcoming & tracked rocket launches from Launch Library 2
create table public.launches (
  id uuid primary key default gen_random_uuid(),
  agency_id bigint not null references public.agencies(id) on delete restrict,
  external_launch_id text not null,
  name text not null,
  slug text,
  mission_name text,
  mission_type text,
  orbit_name text,
  pad_name text,
  location_name text,
  net timestamptz,
  window_start timestamptz,
  window_end timestamptz,
  status_name text not null,
  status_abbrev text,
  webcast_url text,
  webcast_live boolean not null default false,
  payload_hash text not null,
  is_active boolean not null default true,
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint launches_agency_external_unique unique (agency_id, external_launch_id),
  constraint launches_window_order_check check (
    window_end is null or window_start is null or window_end >= window_start
  ),
  constraint launches_webcast_url_scheme_check check (
    webcast_url is null or webcast_url ~ '^https?://'
  )
);

create trigger trg_launches_updated_at
  before update on public.launches
  for each row execute function public.set_updated_at();

-- 4. Private per-user launch watchlists
create table public.user_watchlists (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  launch_id uuid not null references public.launches(id) on delete cascade,
  notes text,
  created_at timestamptz not null default now(),
  constraint user_watchlists_user_launch_unique unique (user_id, launch_id)
);

-- 5. Private per-user alert rules
create table public.user_alert_rules (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  watchlist_id uuid references public.user_watchlists(id) on delete cascade,
  launch_id uuid not null references public.launches(id) on delete cascade,
  minutes_before integer not null check (minutes_before > 0 and minutes_before <= 10080),
  channel text not null default 'email' check (channel in ('email', 'push', 'webhook')),
  is_enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_user_alert_rules_updated_at
  before update on public.user_alert_rules
  for each row execute function public.set_updated_at();

-- 6. GDPR consent history per user
create table public.consent_records (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  purpose text not null check (
    purpose in ('terms_of_service', 'privacy_policy', 'launch_alerts', 'product_analytics')
  ),
  policy_version text not null,
  granted_at timestamptz not null default now(),
  withdrawn_at timestamptz,
  source text not null default 'web',
  constraint consent_records_withdrawn_after_granted check (
    withdrawn_at is null or withdrawn_at >= granted_at
  )
);
