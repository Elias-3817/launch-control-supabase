-- 0003_rls_policies.sql
-- Enables Row-Level Security on EVERY public table, adds covering indexes for all
-- policy columns and foreign keys, and enforces strict role-based access rules.

-- ============================================================================
-- 1. Enable RLS on every single table in public
-- ============================================================================
alter table public.profiles enable row level security;
alter table public.agencies enable row level security;
alter table public.launches enable row level security;
alter table public.user_watchlists enable row level security;
alter table public.user_alert_rules enable row level security;
alter table public.consent_records enable row level security;
alter table public.sync_runs enable row level security;
alter table public.sync_quarantine enable row level security;
alter table public.deletion_receipts enable row level security;

-- ============================================================================
-- 2. Indexes on all foreign keys and RLS policy filter columns
--    Note: launches(agency_id) is already covered by UNIQUE(agency_id, external_launch_id),
--    and user_watchlists(user_id) is already covered by UNIQUE(user_id, launch_id).
-- ============================================================================
create index idx_launches_active_net
  on public.launches (net)
  where is_active = true;

create index idx_user_watchlists_launch_id
  on public.user_watchlists (launch_id);

create index idx_user_alert_rules_user_id
  on public.user_alert_rules (user_id);

create index idx_user_alert_rules_watchlist_id
  on public.user_alert_rules (watchlist_id);

create index idx_user_alert_rules_launch_id
  on public.user_alert_rules (launch_id);

create index idx_consent_records_user_id
  on public.consent_records (user_id);

create index idx_sync_quarantine_sync_run_id
  on public.sync_quarantine (sync_run_id);

-- ============================================================================
-- 3. Defense-in-depth privilege revocations
-- ============================================================================
-- Public catalog: read-only for anon and authenticated (only worker / service_role writes)
revoke insert, update, delete, truncate on public.agencies, public.launches from anon, authenticated;

-- Private user tables: anon gets zero access
revoke all on public.profiles, public.user_watchlists, public.user_alert_rules, public.consent_records from anon;

-- Operational / internal tables: neither anon nor authenticated gets any access
revoke all on public.sync_runs, public.sync_quarantine, public.deletion_receipts from anon, authenticated;

-- ============================================================================
-- 4. RLS Policies
--    Every auth.uid() call is wrapped in (select auth.uid()) so Postgres evaluates
--    it once per query (initPlan) instead of once per scanned row.
-- ============================================================================

-- agencies: public read-only catalog
create policy "agencies_public_read"
  on public.agencies
  for select
  to anon, authenticated
  using (true);

-- launches: public read-only catalog (only active launches visible to app clients)
create policy "launches_public_read_active"
  on public.launches
  for select
  to anon, authenticated
  using (is_active = true);

-- profiles: owner-only CRUD for authenticated users
create policy "profiles_select_own"
  on public.profiles
  for select
  to authenticated
  using ((select auth.uid()) = id);

create policy "profiles_insert_own"
  on public.profiles
  for insert
  to authenticated
  with check ((select auth.uid()) = id);

create policy "profiles_update_own"
  on public.profiles
  for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create policy "profiles_delete_own"
  on public.profiles
  for delete
  to authenticated
  using ((select auth.uid()) = id);

-- user_watchlists: owner-only CRUD for authenticated users
create policy "watchlists_select_own"
  on public.user_watchlists
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "watchlists_insert_own"
  on public.user_watchlists
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy "watchlists_update_own"
  on public.user_watchlists
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "watchlists_delete_own"
  on public.user_watchlists
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);

-- user_alert_rules: owner-only CRUD, plus cross-table ownership check if watchlist_id is linked
create policy "alert_rules_select_own"
  on public.user_alert_rules
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "alert_rules_insert_own"
  on public.user_alert_rules
  for insert
  to authenticated
  with check (
    (select auth.uid()) = user_id
    and (
      watchlist_id is null
      or exists (
        select 1
        from public.user_watchlists w
        where w.id = watchlist_id
          and w.user_id = (select auth.uid())
      )
    )
  );

create policy "alert_rules_update_own"
  on public.user_alert_rules
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (
      watchlist_id is null
      or exists (
        select 1
        from public.user_watchlists w
        where w.id = watchlist_id
          and w.user_id = (select auth.uid())
      )
    )
  );

create policy "alert_rules_delete_own"
  on public.user_alert_rules
  for delete
  to authenticated
  using ((select auth.uid()) = user_id);

-- consent_records: owner can read, grant (insert), and withdraw (update withdrawn_at).
-- Direct deletion is intentionally omitted; erasure runs via delete_user_account().
create policy "consent_select_own"
  on public.consent_records
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "consent_insert_own"
  on public.consent_records
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy "consent_update_own"
  on public.consent_records
  for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- sync_runs, sync_quarantine, deletion_receipts:
-- Intentionally ZERO policies for anon / authenticated (default-deny under RLS).
