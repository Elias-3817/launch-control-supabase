-- scripts/audit_supabase.sql
-- 60-Second Health & Security Audit for AI-Written Supabase Backends
--
-- Run against any Supabase Postgres database (local or staging):
--   psql "$DB_URL" -v ON_ERROR_STOP=1 -f scripts/audit_supabase.sql
--
-- Checks:
--   1. Public tables with Row-Level Security (RLS) disabled
--   2. Dangerous wide-open RLS policies (USING (true) / WITH CHECK (true))
--   3. Foreign keys in public missing a covering index
--   4. SECURITY DEFINER functions missing SET search_path
--   5. Duplicate indexes (and unused non-PK/non-unique indexes)
--   6. Executive PASS/FAIL scorecard

\echo '===================================================================='
\echo '  LAUNCH CONTROL — 60-SECOND SUPABASE SECURITY & PERFORMANCE AUDIT'
\echo '===================================================================='

\echo ''
\echo '--- [1/5] CRITICAL: Public tables with RLS DISABLED ---'
select
  schemaname,
  tablename,
  'FAIL: ALTER TABLE ' || quote_ident(schemaname) || '.' || quote_ident(tablename) || ' ENABLE ROW LEVEL SECURITY;' as remediation
from pg_tables
where schemaname = 'public'
  and rowsecurity = false
order by tablename;

\echo ''
\echo '--- [2/5] CRITICAL: Wide-open RLS policies (writes or private tables with true) ---'
with private_tables as (
  select distinct c.table_name
  from information_schema.columns c
  where c.table_schema = 'public'
    and (
      c.column_name in ('user_id', 'owner_id', 'email', 'phone')
      or c.table_name in ('profiles', 'consent_records', 'deletion_receipts', 'sync_runs', 'sync_quarantine')
    )
)
select
  p.tablename,
  p.policyname,
  p.cmd,
  p.roles,
  p.qual as using_expr,
  p.with_check as with_check_expr,
  case
    when p.cmd in ('INSERT', 'UPDATE', 'DELETE', 'ALL') then 'FAIL: Wide-open write policy'
    else 'FAIL: Wide-open SELECT on private table'
  end as finding
from pg_policies p
left join private_tables pt on pt.table_name = p.tablename
where p.schemaname = 'public'
  and (
    (
      p.cmd in ('INSERT', 'UPDATE', 'DELETE', 'ALL')
      and (
        lower(btrim(coalesce(p.qual, ''))) in ('true', '(true)')
        or lower(btrim(coalesce(p.with_check, ''))) in ('true', '(true)')
      )
    )
    or (
      p.cmd = 'SELECT'
      and pt.table_name is not null
      and lower(btrim(coalesce(p.qual, ''))) in ('true', '(true)')
    )
  )
order by p.tablename, p.policyname;

\echo ''
\echo '--- [3/5] PERFORMANCE: Foreign keys in public missing a covering index ---'
with fk_cols as (
  select
    con.oid as constraint_oid,
    con.conname as constraint_name,
    con.conrelid,
    rel.relname as table_name,
    con.conkey as fk_attnums,
    (
      select string_agg(att.attname, ', ' order by u.ord)
      from unnest(con.conkey) with ordinality as u(attnum, ord)
      join pg_attribute att on att.attrelid = con.conrelid and att.attnum = u.attnum
    ) as fk_columns
  from pg_constraint con
  join pg_class rel on rel.oid = con.conrelid
  join pg_namespace nsp on nsp.oid = rel.relnamespace
  where con.contype = 'f'
    and nsp.nspname = 'public'
)
select
  fk.table_name,
  fk.constraint_name,
  fk.fk_columns,
  'CREATE INDEX idx_' || fk.table_name || '_' || replace(fk.fk_columns, ', ', '_') ||
    ' ON public.' || quote_ident(fk.table_name) || ' (' || fk.fk_columns || ');' as suggested_index
from fk_cols fk
where not exists (
  select 1
  from pg_index idx
  where idx.indrelid = fk.conrelid
    and idx.indisvalid
    and idx.indpred is null
    and (string_to_array(idx.indkey::text, ' ')::int2[])[1:array_length(fk.fk_attnums, 1)] = fk.fk_attnums
)
order by fk.table_name, fk.constraint_name;

\echo ''
\echo '--- [4/5] CRITICAL: SECURITY DEFINER functions missing SET search_path ---'
select
  n.nspname as schema_name,
  p.proname as function_name,
  pg_get_function_identity_arguments(p.oid) as args,
  'FAIL: Add SET search_path = '''' to function definition' as remediation
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.prosecdef = true
  and not exists (
    select 1
    from unnest(coalesce(p.proconfig, array[]::text[])) cfg
    where cfg like 'search_path=%'
  )
order by p.proname;

\echo ''
\echo '--- [5/5] HYGIENE: Duplicate indexes in public ---'
with idx_defs as (
  select
    rel.relname as table_name,
    idx_rel.relname as index_name,
    idx.indkey::int2[] as key_cols,
    coalesce(pg_get_expr(idx.indpred, idx.indrelid), '') as predicate,
    am.amname as access_method
  from pg_index idx
  join pg_class rel on rel.oid = idx.indrelid
  join pg_class idx_rel on idx_rel.oid = idx.indexrelid
  join pg_namespace nsp on nsp.oid = rel.relnamespace
  join pg_am am on am.oid = idx_rel.relam
  where nsp.nspname = 'public'
    and idx.indisvalid
)
select
  a.table_name,
  a.index_name as index_a,
  b.index_name as index_b,
  'FAIL: Duplicate index definition' as finding
from idx_defs a
join idx_defs b
  on a.table_name = b.table_name
  and a.key_cols = b.key_cols
  and a.predicate = b.predicate
  and a.access_method = b.access_method
  and a.index_name < b.index_name
order by a.table_name, a.index_name;

\echo ''
\echo '--- [INFO] Unused non-PK / non-unique indexes (review in prod after traffic, not on fresh DBs) ---'
select
  s.relname as table_name,
  s.indexrelname as index_name,
  s.idx_scan,
  pg_size_pretty(pg_relation_size(s.indexrelid)) as index_size
from pg_stat_user_indexes s
join pg_index i on i.indexrelid = s.indexrelid
where s.schemaname = 'public'
  and not i.indisprimary
  and not i.indisunique
  and s.idx_scan = 0
order by pg_relation_size(s.indexrelid) desc, s.relname, s.indexrelname;

\echo ''
\echo '--- SCORECARD SUMMARY ---'
with
  rls_off as (
    select count(*) as cnt from pg_tables where schemaname = 'public' and rowsecurity = false
  ),
  private_tables as (
    select distinct c.table_name
    from information_schema.columns c
    where c.table_schema = 'public'
      and (
        c.column_name in ('user_id', 'owner_id', 'email', 'phone')
        or c.table_name in ('profiles', 'consent_records', 'deletion_receipts', 'sync_runs', 'sync_quarantine')
      )
  ),
  open_policies as (
    select count(*) as cnt
    from pg_policies p
    left join private_tables pt on pt.table_name = p.tablename
    where p.schemaname = 'public'
      and (
        (
          p.cmd in ('INSERT', 'UPDATE', 'DELETE', 'ALL')
          and (
            lower(btrim(coalesce(p.qual, ''))) in ('true', '(true)')
            or lower(btrim(coalesce(p.with_check, ''))) in ('true', '(true)')
          )
        )
        or (
          p.cmd = 'SELECT'
          and pt.table_name is not null
          and lower(btrim(coalesce(p.qual, ''))) in ('true', '(true)')
        )
      )
  ),
  fk_missing_idx as (
    select count(*) as cnt
    from pg_constraint con
    join pg_class rel on rel.oid = con.conrelid
    join pg_namespace nsp on nsp.oid = rel.relnamespace
    where con.contype = 'f'
      and nsp.nspname = 'public'
      and not exists (
        select 1
        from pg_index idx
        where idx.indrelid = con.conrelid
          and idx.indisvalid
          and idx.indpred is null
          and (string_to_array(idx.indkey::text, ' ')::int2[])[1:array_length(con.conkey, 1)] = con.conkey
      )
  ),
  unsafe_secdef as (
    select count(*) as cnt
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public'
      and p.prosecdef = true
      and not exists (
        select 1
        from unnest(coalesce(p.proconfig, array[]::text[])) cfg
        where cfg like 'search_path=%'
      )
  ),
  dup_indexes as (
    select count(*) as cnt
    from (
      select rel.relname, idx.indkey::int2[], coalesce(pg_get_expr(idx.indpred, idx.indrelid), ''), am.amname
      from pg_index idx
      join pg_class rel on rel.oid = idx.indrelid
      join pg_class idx_rel on idx_rel.oid = idx.indexrelid
      join pg_namespace nsp on nsp.oid = rel.relnamespace
      join pg_am am on am.oid = idx_rel.relam
      where nsp.nspname = 'public'
        and idx.indisvalid
      group by 1, 2, 3, 4
      having count(*) > 1
    ) d
  )
select check_name, issue_count, case when issue_count = 0 then 'PASS' else 'FAIL' end as status
from (
  values
    ('1. Public tables missing RLS',                    (select cnt from rls_off)),
    ('2. Wide-open RLS policies (writes/private)',      (select cnt from open_policies)),
    ('3. Foreign keys missing covering index',          (select cnt from fk_missing_idx)),
    ('4. SECURITY DEFINER missing SET search_path',     (select cnt from unsafe_secdef)),
    ('5. Duplicate indexes in public',                  (select cnt from dup_indexes))
) as summary(check_name, issue_count);
