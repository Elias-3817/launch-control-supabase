"""Shared pytest fixtures and Supabase JWT/role helpers."""

from __future__ import annotations

import json
import os
from typing import Any, Iterator

import psycopg
import pytest

DEFAULT_DB_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"

ALICE_ID = "11111111-1111-4111-8111-111111111111"
BOB_ID = "22222222-2222-4222-8222-222222222222"


@pytest.fixture(scope="session")
def db_url() -> str:
    return os.environ.get("DATABASE_URL", DEFAULT_DB_URL)


@pytest.fixture()
def db_conn(db_url: str) -> Iterator[psycopg.Connection[Any]]:
    with psycopg.connect(db_url) as conn:
        yield conn


def set_supabase_role(cur: psycopg.Cursor[Any], role: str, user_id: str | None = None) -> None:
    """Impersonate a Supabase PostgREST role & JWT claims inside the current transaction."""
    if role not in ("anon", "authenticated", "service_role"):
        raise ValueError(f"Unsupported role: {role}")

    cur.execute(f"set local role {role}")
    if user_id is not None:
        claims = json.dumps({"sub": user_id, "role": role, "aud": "authenticated"})
        cur.execute("select set_config('request.jwt.claim.sub', %s, true)", (user_id,))
        cur.execute("select set_config('request.jwt.claim.role', %s, true)", (role,))
        cur.execute("select set_config('request.jwt.claims', %s, true)", (claims,))
    else:
        cur.execute("select set_config('request.jwt.claim.sub', '', true)")
        cur.execute("select set_config('request.jwt.claim.role', %s, true)", (role,))
        cur.execute(
            "select set_config('request.jwt.claims', %s, true)",
            (json.dumps({"role": role}),),
        )


def reset_test_tables(conn: psycopg.Connection[Any]) -> None:
    """Clear mutable test data while preserving seeded agencies and Alice/Bob users."""
    with conn.cursor() as cur:
        cur.execute(
            """
            truncate table
              public.user_alert_rules,
              public.user_watchlists,
              public.consent_records,
              public.sync_quarantine,
              public.sync_runs,
              public.launches
            restart identity cascade
            """
        )
    conn.commit()
