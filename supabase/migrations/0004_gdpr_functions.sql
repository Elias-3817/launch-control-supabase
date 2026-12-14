-- 0004_gdpr_functions.sql
-- GDPR Right of Access (export_user_data) and Right to Erasure (delete_user_account).
-- Both functions are SECURITY DEFINER with SET search_path = '' and strictly scoped to auth.uid().

-- 1. Right of Access: return all personal & account data for the authenticated caller as JSONB
create or replace function public.export_user_data()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_profile jsonb;
  v_watchlists jsonb;
  v_alert_rules jsonb;
  v_consents jsonb;
begin
  if v_uid is null then
    raise exception 'Authentication required' using errcode = '42501';
  end if;

  select pg_catalog.to_jsonb(p.*)
  into v_profile
  from public.profiles p
  where p.id = v_uid;

  select coalesce(
    pg_catalog.jsonb_agg(
      pg_catalog.jsonb_build_object(
        'id', w.id,
        'launch_id', w.launch_id,
        'launch_name', l.name,
        'launch_net', l.net,
        'notes', w.notes,
        'created_at', w.created_at
      )
      order by w.created_at asc
    ),
    '[]'::jsonb
  )
  into v_watchlists
  from public.user_watchlists w
  join public.launches l on l.id = w.launch_id
  where w.user_id = v_uid;

  select coalesce(
    pg_catalog.jsonb_agg(
      pg_catalog.jsonb_build_object(
        'id', a.id,
        'watchlist_id', a.watchlist_id,
        'launch_id', a.launch_id,
        'minutes_before', a.minutes_before,
        'channel', a.channel,
        'is_enabled', a.is_enabled,
        'created_at', a.created_at,
        'updated_at', a.updated_at
      )
      order by a.created_at asc
    ),
    '[]'::jsonb
  )
  into v_alert_rules
  from public.user_alert_rules a
  where a.user_id = v_uid;

  select coalesce(
    pg_catalog.jsonb_agg(
      pg_catalog.jsonb_build_object(
        'id', c.id,
        'purpose', c.purpose,
        'policy_version', c.policy_version,
        'granted_at', c.granted_at,
        'withdrawn_at', c.withdrawn_at,
        'source', c.source
      )
      order by c.granted_at asc
    ),
    '[]'::jsonb
  )
  into v_consents
  from public.consent_records c
  where c.user_id = v_uid;

  return pg_catalog.jsonb_build_object(
    'exported_at', pg_catalog.now(),
    'user_id', v_uid,
    'profile', coalesce(v_profile, '{}'::jsonb),
    'watchlists', v_watchlists,
    'alert_rules', v_alert_rules,
    'consent_records', v_consents
  );
end;
$$;

revoke all on function public.export_user_data() from public, anon;
grant execute on function public.export_user_data() to authenticated;

-- 2. Right to Erasure: delete caller's personal data + auth.users record and write an anonymous receipt
create or replace function public.delete_user_account()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_requested_at timestamptz := pg_catalog.now();
  v_user_hash text;
  v_alert_count integer := 0;
  v_watchlist_count integer := 0;
  v_consent_count integer := 0;
  v_profile_count integer := 0;
  v_deleted_counts jsonb;
  v_receipt_id uuid;
  v_completed_at timestamptz;
begin
  if v_uid is null then
    raise exception 'Authentication required' using errcode = '42501';
  end if;

  v_user_hash := pg_catalog.encode(
    pg_catalog.sha256(pg_catalog.convert_to('launch-control-erasure:' || v_uid::text, 'UTF8')),
    'hex'
  );

  delete from public.user_alert_rules where user_id = v_uid;
  get diagnostics v_alert_count = row_count;

  delete from public.user_watchlists where user_id = v_uid;
  get diagnostics v_watchlist_count = row_count;

  delete from public.consent_records where user_id = v_uid;
  get diagnostics v_consent_count = row_count;

  delete from public.profiles where id = v_uid;
  get diagnostics v_profile_count = row_count;

  delete from auth.users where id = v_uid;

  v_deleted_counts := pg_catalog.jsonb_build_object(
    'profiles', v_profile_count,
    'user_watchlists', v_watchlist_count,
    'user_alert_rules', v_alert_count,
    'consent_records', v_consent_count
  );

  insert into public.deletion_receipts (
    user_id_hash,
    requested_at,
    completed_at,
    deleted_counts
  )
  values (
    v_user_hash,
    v_requested_at,
    pg_catalog.now(),
    v_deleted_counts
  )
  returning id, completed_at into v_receipt_id, v_completed_at;

  return pg_catalog.jsonb_build_object(
    'receipt_id', v_receipt_id,
    'user_id_hash', v_user_hash,
    'completed_at', v_completed_at,
    'deleted_counts', v_deleted_counts
  );
end;
$$;

revoke all on function public.delete_user_account() from public, anon;
grant execute on function public.delete_user_account() to authenticated;
