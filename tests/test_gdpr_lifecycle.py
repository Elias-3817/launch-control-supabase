"""Tests for GDPR lifecycle: consent grant/withdraw, data export, clean erasure, and PII log masking."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import uuid

import psycopg
import pytest

from tests.conftest import ALICE_ID, reset_test_tables, set_supabase_role
from worker.logger import PIIMaskingJSONFormatter, mask_pii_text


def _create_ephemeral_user(conn: psycopg.Connection) -> tuple[str, str, str]:
    """Create a real auth.users account with PII so erasure tests can safely delete it."""
    uid = str(uuid.uuid4())
    email = f"gdpr.{uid[:8]}@example.test"
    phone = "+33 6 12 34 56 78"

    with conn.cursor() as cur:
        cur.execute(
            """
            insert into auth.users (
              instance_id, id, aud, role, email, encrypted_password,
              email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
            )
            values (
              '00000000-0000-0000-0000-000000000000',
              %s, 'authenticated', 'authenticated', %s,
              '$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234',
              now(),
              '{"provider":"email","providers":["email"]}'::jsonb,
              '{"display_name":"Marie Curie"}'::jsonb,
              now(), now()
            )
            """,
            (uid, email),
        )
        cur.execute(
            "update public.profiles set phone = %s, timezone = 'Europe/Paris' where id = %s",
            (phone, uid),
        )
    conn.commit()
    return uid, email, phone


def test_consent_grant_and_withdrawal(db_conn: psycopg.Connection) -> None:
    reset_test_tables(db_conn)

    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", ALICE_ID)

            cur.execute(
                """
                insert into public.consent_records (user_id, purpose, policy_version, source)
                values (%s, 'launch_alerts', '2026-12-01', 'web')
                returning id, granted_at, withdrawn_at
                """,
                (ALICE_ID,),
            )
            consent_id, granted_at, withdrawn_at = cur.fetchone()
            assert granted_at is not None
            assert withdrawn_at is None

            cur.execute(
                """
                update public.consent_records
                set withdrawn_at = now()
                where id = %s
                returning withdrawn_at
                """,
                (consent_id,),
            )
            new_withdrawn_at = cur.fetchone()[0]
            assert new_withdrawn_at is not None
            assert new_withdrawn_at >= granted_at


def test_gdpr_export_and_clean_erasure_with_anonymous_receipt(
    db_conn: psycopg.Connection,
) -> None:
    reset_test_tables(db_conn)
    uid, email, phone = _create_ephemeral_user(db_conn)

    # Seed one launch and create user-owned data for our ephemeral user + Alice
    with db_conn.cursor() as cur:
        cur.execute("select id from public.agencies where external_agency_id = 121")
        agency_id = cur.fetchone()[0]
        cur.execute(
            """
            insert into public.launches (
              agency_id, external_launch_id, name, status_name, payload_hash, is_active
            )
            values (%s, 'gdpr-launch-1', 'Falcon 9 | GDPR Test', 'Go for Launch', 'hash-gdpr', true)
            returning id::text
            """,
            (agency_id,),
        )
        launch_id = cur.fetchone()[0]

        # Give Alice a watchlist row too so we prove export/erasure never touches other users
        cur.execute(
            "insert into public.user_watchlists (user_id, launch_id, notes) values (%s, %s, 'Alice private note')",
            (ALICE_ID, launch_id),
        )
    db_conn.commit()

    # Populate ephemeral user's watchlist, alert rule, and consent records as authenticated caller
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", uid)
            cur.execute(
                """
                insert into public.user_watchlists (user_id, launch_id, notes)
                values (%s, %s, 'Notify before liftoff')
                returning id::text
                """,
                (uid, launch_id),
            )
            watchlist_id = cur.fetchone()[0]

            cur.execute(
                """
                insert into public.user_alert_rules (user_id, watchlist_id, launch_id, minutes_before)
                values (%s, %s, %s, 45)
                """,
                (uid, watchlist_id, launch_id),
            )
            cur.execute(
                """
                insert into public.consent_records (user_id, purpose, policy_version)
                values
                  (%s, 'terms_of_service', '2026-12-01'),
                  (%s, 'launch_alerts', '2026-12-01')
                """,
                (uid, uid),
            )

    # 1. anon cannot execute GDPR functions
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.transaction():
            with db_conn.cursor() as cur:
                set_supabase_role(cur, "anon")
                cur.execute("select public.export_user_data()")

    # 2. Right of Access: export_user_data() returns full personal bundle scoped to caller
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", uid)
            cur.execute("select public.export_user_data()")
            exported = cur.fetchone()[0]

    assert exported["user_id"] == uid
    assert exported["profile"]["email"] == email
    assert exported["profile"]["phone"] == phone
    assert len(exported["watchlists"]) == 1
    assert exported["watchlists"][0]["launch_name"] == "Falcon 9 | GDPR Test"
    assert len(exported["alert_rules"]) == 1
    assert len(exported["consent_records"]) == 2
    assert "Alice private note" not in json.dumps(exported)

    # 3. Right to Erasure: delete_user_account() wipes all user data + writes anonymous receipt
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "authenticated", uid)
            cur.execute("select public.delete_user_account()")
            receipt = cur.fetchone()[0]

    expected_hash = hashlib.sha256(f"launch-control-erasure:{uid}".encode("utf-8")).hexdigest()
    assert receipt["user_id_hash"] == expected_hash
    assert receipt["deleted_counts"] == {
        "profiles": 1,
        "user_watchlists": 1,
        "user_alert_rules": 1,
        "consent_records": 2,
    }

    with db_conn.cursor() as cur:
        for query in (
            "select count(*) from auth.users where id = %s",
            "select count(*) from public.profiles where id = %s",
            "select count(*) from public.user_watchlists where user_id = %s",
            "select count(*) from public.user_alert_rules where user_id = %s",
            "select count(*) from public.consent_records where user_id = %s",
        ):
            cur.execute(query, (uid,))
            assert cur.fetchone()[0] == 0

        # Receipt exists and contains ZERO PII (no email, phone, name, or raw UUID)
        cur.execute(
            "select to_jsonb(r.*) from public.deletion_receipts r where r.id = %s",
            (receipt["receipt_id"],),
        )
        stored_receipt_json = json.dumps(cur.fetchone()[0])
        assert email not in stored_receipt_json
        assert phone not in stored_receipt_json
        assert "Marie Curie" not in stored_receipt_json
        assert uid not in stored_receipt_json
        assert expected_hash in stored_receipt_json

        # Alice's watchlist is untouched
        cur.execute("select count(*) from public.user_watchlists where user_id = %s", (ALICE_ID,))
        assert cur.fetchone()[0] == 1


def test_pii_log_masking_scrubs_personal_data_and_preserves_technical_ids() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(PIIMaskingJSONFormatter())

    test_logger = logging.getLogger("launch_control.test_pii")
    test_logger.handlers.clear()
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    launch_uuid = "204d06d4-dc38-4551-9f8b-129db30504c5"
    iso_time = "2026-12-14T02:10:58Z"

    test_logger.info(
        f"Alert failed for claire@example.test phone +33 6 12 34 56 78 and (555) 867-5309 "
        f"on launch {launch_uuid} at {iso_time}",
        extra={
            "email": "alice@example.com",
            "phone": "+254 712 345 678",
            "display_name": "Alice K.",
            "launch_name": "Falcon 9 Block 5 | USSF-321",
            "launch_uuid": launch_uuid,
        },
    )

    raw_output = stream.getvalue().strip()
    parsed = json.loads(raw_output)

    # All PII is stripped from both message and structured extra fields
    assert "claire@example.test" not in raw_output
    assert "alice@example.com" not in raw_output
    assert "+33 6 12 34 56 78" not in raw_output
    assert "(555) 867-5309" not in raw_output
    assert "+254 712 345 678" not in raw_output
    assert "Alice K." not in raw_output
    assert "[REDACTED_EMAIL]" in parsed["message"]
    assert "[REDACTED_PHONE]" in parsed["message"]
    assert parsed["extra"]["email"] == "[REDACTED]"
    assert parsed["extra"]["phone"] == "[REDACTED]"
    assert parsed["extra"]["display_name"] == "[REDACTED]"

    # Non-PII operational identifiers stay intact for debugging
    assert launch_uuid in parsed["message"]
    assert iso_time in parsed["message"]
    assert parsed["extra"]["launch_name"] == "Falcon 9 Block 5 | USSF-321"
    assert mask_pii_text(f"id={launch_uuid} ts={iso_time}") == f"id={launch_uuid} ts={iso_time}"
