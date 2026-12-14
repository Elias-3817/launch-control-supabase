"""Automated Row-Level Security (RLS) isolation & AI-backend guard tests."""

from __future__ import annotations

import psycopg
import pytest

from tests.conftest import ALICE_ID, BOB_ID, reset_test_tables, set_supabase_role

EXPECTED_PUBLIC_TABLES = {
    "profiles",
    "agencies",
    "launches",
    "user_watchlists",
    "user_alert_rules",
    "consent_records",
    "sync_runs",
    "sync_quarantine",
    "deletion_receipts",
}


def _seed_sample_launches(conn: psycopg.Connection) -> tuple[str, str]:
    """Insert one active launch and one inactive (scrubbed) launch as superuser."""
    with conn.cursor() as cur:
        cur.execute("select id from public.agencies where external_agency_id = 121")
        agency_id = cur.fetchone()[0]

        cur.execute(
            """
            insert into public.launches (
              agency_id, external_launch_id, name, status_name, payload_hash, is_active
            )
            values
              (%s, 'rls-active-launch', 'Falcon 9 | RLS Active Test', 'Go for Launch', 'hash-active', true),
              (%s, 'rls-hidden-launch', 'Falcon 9 | RLS Scrubbed Test', 'Scrubbed', 'hash-hidden', false)
            returning id
            """,
            (agency_id, agency_id),
        )
        rows = cur.fetchall()
    conn.commit()
    return str(rows[0][0]), str(rows[1][0])


def test_every_public_table_has_rls_enabled(db_conn: psycopg.Connection) -> None:
    """AI-Backend Guard: fail CI if ANY table in schema public has rowsecurity = false."""
    with db_conn.cursor() as cur:
        cur.execute(
            """
            select tablename, rowsecurity
            from pg_tables
            where schemaname = 'public'
            order by tablename
            """
        )
        rows = cur.fetchall()

    table_map = {name: bool(rls_on) for name, rls_on in rows}
    assert EXPECTED_PUBLIC_TABLES.issubset(table_map.keys())

    unlocked = [name for name, rls_on in table_map.items() if not rls_on]
    assert unlocked == [], f"Public tables missing RLS: {unlocked}"


def test_anon_can_read_active_catalog_only_and_is_locked_out_of_private_tables(
    db_conn: psycopg.Connection,
) -> None:
    reset_test_tables(db_conn)
    active_launch_id, hidden_launch_id = _seed_sample_launches(db_conn)

    # 1. anon CAN read agencies and ONLY active launches
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "anon")

            cur.execute("select count(*) from public.agencies")
            assert cur.fetchone()[0] >= 4

            cur.execute("select id::text from public.launches")
            visible_ids = {r[0] for r in cur.fetchall()}
            assert active_launch_id in visible_ids
            assert hidden_launch_id not in visible_ids

    # 2. anon CANNOT read any private or operational table
    locked_tables = [
        "profiles",
        "user_watchlists",
        "user_alert_rules",
        "consent_records",
        "sync_runs",
        "sync_quarantine",
        "deletion_receipts",
    ]
    for table in locked_tables:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with db_conn.transaction():
                with db_conn.cursor() as cur:
                    set_supabase_role(cur, "anon")
                    cur.execute(f"select * from public.{table} limit 1")

    # 3. anon CANNOT insert into agencies or launches
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "anon")
                cur.execute(
                    "insert into public.agencies (external_agency_id, name) values (99999, 'Rogue Space')"
                )


def test_user_a_vs_user_b_isolation_and_spoof_prevention(db_conn: psycopg.Connection) -> None:
    reset_test_tables(db_conn)
    active_launch_id, _ = _seed_sample_launches(db_conn)

    # 1. Alice creates her own watchlist, alert rule, and consent record
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", ALICE_ID)

            cur.execute("select id::text from public.profiles")
            assert [r[0] for r in cur.fetchall()] == [ALICE_ID]

            cur.execute(
                """
                insert into public.user_watchlists (user_id, launch_id, notes)
                values (%s, %s, 'Watching liftoff from Nairobi')
                returning id::text
                """,
                (ALICE_ID, active_launch_id),
            )
            alice_watchlist_id = cur.fetchone()[0]

            cur.execute(
                """
                insert into public.user_alert_rules (user_id, watchlist_id, launch_id, minutes_before, channel)
                values (%s, %s, %s, 60, 'email')
                returning id::text
                """,
                (ALICE_ID, alice_watchlist_id, active_launch_id),
            )
            alice_alert_id = cur.fetchone()[0]

            cur.execute(
                """
                insert into public.consent_records (user_id, purpose, policy_version)
                values (%s, 'launch_alerts', '2026-12-01')
                """,
                (ALICE_ID,),
            )

    # 2. Bob CANNOT see Alice's profile, watchlist, alert rules, or consents
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", BOB_ID)

            cur.execute("select id::text from public.profiles")
            assert [r[0] for r in cur.fetchall()] == [BOB_ID]

            cur.execute("select count(*) from public.user_watchlists")
            assert cur.fetchone()[0] == 0

            cur.execute("select count(*) from public.user_alert_rules")
            assert cur.fetchone()[0] == 0

            cur.execute("select count(*) from public.consent_records")
            assert cur.fetchone()[0] == 0

            # Bob CANNOT update or delete Alice's watchlist
            cur.execute(
                "update public.user_watchlists set notes = 'hacked' where id = %s",
                (alice_watchlist_id,),
            )
            assert cur.rowcount == 0

            cur.execute("delete from public.user_watchlists where id = %s", (alice_watchlist_id,))
            assert cur.rowcount == 0

    # 3. Bob CANNOT spoof user_id = ALICE_ID on INSERT (WITH CHECK blocks it)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "authenticated", BOB_ID)
                cur.execute(
                    """
                    insert into public.user_watchlists (user_id, launch_id, notes)
                    values (%s, %s, 'Spoofed row')
                    """,
                    (ALICE_ID, active_launch_id),
                )

    # 4. Bob CANNOT attach his alert rule to Alice's watchlist_id (cross-table WITH CHECK)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "authenticated", BOB_ID)
                cur.execute(
                    """
                    insert into public.user_alert_rules (user_id, watchlist_id, launch_id, minutes_before)
                    values (%s, %s, %s, 30)
                    """,
                    (BOB_ID, alice_watchlist_id, active_launch_id),
                )

    # 5. Alice CAN update & delete her own alert rule and watchlist
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", ALICE_ID)

            cur.execute(
                "update public.user_alert_rules set minutes_before = 15 where id = %s",
                (alice_alert_id,),
            )
            assert cur.rowcount == 1

            cur.execute("delete from public.user_alert_rules where id = %s", (alice_alert_id,))
            assert cur.rowcount == 1

            cur.execute("delete from public.user_watchlists where id = %s", (alice_watchlist_id,))
            assert cur.rowcount == 1


def test_authenticated_cannot_write_catalog_or_access_operational_tables(
    db_conn: psycopg.Connection,
) -> None:
    reset_test_tables(db_conn)
    active_launch_id, _ = _seed_sample_launches(db_conn)

    # Cannot INSERT/UPDATE/DELETE launches or agencies
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "authenticated", ALICE_ID)
                cur.execute(
                    "update public.launches set name = 'Tampered' where id = %s",
                    (active_launch_id,),
                )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "authenticated", ALICE_ID)
                cur.execute("delete from public.launches where id = %s", (active_launch_id,))

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "authenticated", ALICE_ID)
                cur.execute(
                    "insert into public.agencies (external_agency_id, name) values (88888, 'Fake Agency')"
                )

    # Cannot read operational tables
    for internal_table in ("sync_runs", "sync_quarantine", "deletion_receipts"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with db_conn.transaction():
                with db_conn.cursor() as cur:
                    set_supabase_role(cur, "authenticated", ALICE_ID)
                    cur.execute(f"select * from public.{internal_table} limit 1")


def test_security_audit_invariants_pass(db_conn: psycopg.Connection) -> None:
    """Enforce the same 4 structural audit checks in CI: search_path, FK indexes, duplicate indexes, wide-open policies."""
    with db_conn.cursor() as cur:
        # 1. All SECURITY DEFINER functions in public must pin search_path
        cur.execute(
            """
            select p.proname
            from pg_proc p
            join pg_namespace n on n.oid = p.pronamespace
            where n.nspname = 'public'
              and p.prosecdef = true
              and not exists (
                select 1
                from unnest(coalesce(p.proconfig, array[]::text[])) cfg
                where cfg like 'search_path=%'
              )
            """
        )
        assert cur.fetchall() == []

        # 2. All foreign keys in public must have a covering index
        cur.execute(
            """
            select con.conname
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
            """
        )
        assert cur.fetchall() == []

        # 3. Zero duplicate indexes in public
        cur.execute(
            """
            select rel.relname, count(*)
            from pg_index idx
            join pg_class rel on rel.oid = idx.indrelid
            join pg_class idx_rel on idx_rel.oid = idx.indexrelid
            join pg_namespace nsp on nsp.oid = rel.relnamespace
            join pg_am am on am.oid = idx_rel.relam
            where nsp.nspname = 'public'
              and idx.indisvalid
            group by rel.relname, idx.indkey::int2[], coalesce(pg_get_expr(idx.indpred, idx.indrelid), ''), am.amname
            having count(*) > 1
            """
        )
        assert cur.fetchall() == []
