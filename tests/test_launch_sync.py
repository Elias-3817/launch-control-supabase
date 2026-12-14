"""Tests for the Launch Library 2 sync engine and resilient HTTP fetcher."""

from __future__ import annotations

from pathlib import Path

import httpx
import psycopg
import pytest

from tests.conftest import ALICE_ID, reset_test_tables, set_supabase_role
from worker.fetcher import (
    FetchFatalError,
    FetchRetryExhaustedError,
    fetch_launches_file,
    fetch_launches_http,
)
from worker.syncer import lock_key_for_source, sync_launches

REPO_ROOT = Path(__file__).resolve().parent.parent
RUN1_PATH = REPO_ROOT / "sample_feeds" / "messy_launches_run1.json"
RUN2_PATH = REPO_ROOT / "sample_feeds" / "messy_launches_run2.json"


def test_run1_and_run2_dedupe_quarantine_hash_skip_and_soft_hide(
    db_conn: psycopg.Connection,
) -> None:
    reset_test_tables(db_conn)

    # --- RUN 1: 4 valid + 1 in-batch duplicate + 3 corrupt rows ---
    res1 = sync_launches(
        db_conn,
        source="ll2_file",
        fetch_fn=lambda: fetch_launches_file(RUN1_PATH),
        complete_feed=True,
    )

    assert res1.status == "succeeded"
    assert res1.fetched == 8
    assert res1.inserted == 4
    assert res1.updated == 0
    assert res1.unchanged == 0
    assert res1.quarantined == 3
    assert res1.deactivated == 0

    with db_conn.cursor() as cur:
        cur.execute("select count(*) from public.launches where is_active = true")
        assert cur.fetchone()[0] == 4

        cur.execute(
            """
            select external_launch_id, error_reason
            from public.sync_quarantine
            where sync_run_id = %s
            order by quarantined_at
            """,
            (res1.run_id,),
        )
        q_rows = cur.fetchall()
        assert len(q_rows) == 3
        reasons = " | ".join(r[1].lower() for r in q_rows)
        assert "window_end" in reasons
        assert "webcast url" in reasons

        # Record updated_at & hash of NASA Artemis II (unchanged in Run 2)
        cur.execute(
            """
            select id, payload_hash, updated_at
            from public.launches
            where external_launch_id = '3f2a9b10-5c44-4d91-9e12-1111aaaa2222'
            """
        )
        nasa_id, nasa_hash_before, nasa_updated_before = cur.fetchone()

        # Record SpaceX USSF-321 hash before +4h delay
        cur.execute(
            """
            select payload_hash, net
            from public.launches
            where external_launch_id = '204d06d4-dc38-4551-9f8b-129db30504c5'
            """
        )
        spacex_hash_before, spacex_net_before = cur.fetchone()

        # Alice watches the ESA Ariane 62 launch that will be scrubbed in Run 2
        cur.execute(
            "select id from public.launches where external_launch_id = '7c8e1f04-8b22-4c77-a411-3333cccc4444'"
        )
        esa_launch_id = cur.fetchone()[0]
        cur.execute(
            """
            insert into public.user_watchlists (user_id, launch_id, notes)
            values (%s, %s, 'Keep even if scrubbed')
            """,
            (ALICE_ID, esa_launch_id),
        )
    db_conn.commit()

    # --- RUN 2: SpaceX delayed +4h (update), NASA & Rocket Lab identical (skip), ESA missing (soft-hide) ---
    res2 = sync_launches(
        db_conn,
        source="ll2_file",
        fetch_fn=lambda: fetch_launches_file(RUN2_PATH),
        complete_feed=True,
    )

    assert res2.status == "succeeded"
    assert res2.fetched == 3
    assert res2.inserted == 0
    assert res2.updated == 1
    assert res2.unchanged == 2
    assert res2.quarantined == 0
    assert res2.deactivated == 1

    with db_conn.cursor() as cur:
        # Unchanged launch had ZERO write (identical hash AND identical updated_at)
        cur.execute(
            "select payload_hash, updated_at from public.launches where id = %s",
            (nasa_id,),
        )
        nasa_hash_after, nasa_updated_after = cur.fetchone()
        assert nasa_hash_after == nasa_hash_before
        assert nasa_updated_after == nasa_updated_before

        # Delayed Falcon 9 updated hash and net timestamp (+4 hours)
        cur.execute(
            """
            select payload_hash, net
            from public.launches
            where external_launch_id = '204d06d4-dc38-4551-9f8b-129db30504c5'
            """
        )
        spacex_hash_after, spacex_net_after = cur.fetchone()
        assert spacex_hash_after != spacex_hash_before
        assert (spacex_net_after - spacex_net_before).total_seconds() == 4 * 3600

        # Scrubbed ESA launch is soft-hidden (is_active = false), NOT hard-deleted
        cur.execute("select is_active from public.launches where id = %s", (esa_launch_id,))
        assert cur.fetchone()[0] is False

        # Alice's watchlist referencing the soft-hidden launch stayed intact!
        cur.execute(
            "select count(*) from public.user_watchlists where user_id = %s and launch_id = %s",
            (ALICE_ID, esa_launch_id),
        )
        assert cur.fetchone()[0] == 1

    # Public catalog query as anon no longer returns the soft-hidden ESA launch
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            set_supabase_role(cur, "anon")
            cur.execute("select count(*) from public.launches where id = %s", (esa_launch_id,))
            assert cur.fetchone()[0] == 0


def test_advisory_lock_prevents_overlapping_sync_runs(
    db_conn: psycopg.Connection, db_url: str
) -> None:
    reset_test_tables(db_conn)
    source = "ll2_lock_test"

    # Hold the advisory lock on a separate Postgres session
    with psycopg.connect(db_url) as lock_holder:
        with lock_holder.cursor() as cur:
            cur.execute("select pg_try_advisory_lock(hashtext(%s))", (lock_key_for_source(source),))
            assert cur.fetchone()[0] is True
        lock_holder.commit()

        res = sync_launches(
            db_conn,
            source=source,
            raw_items=[],
            complete_feed=True,
        )
        assert res.status == "skipped_locked"

        with db_conn.cursor() as cur:
            cur.execute("select status from public.sync_runs where id = %s", (res.run_id,))
            assert cur.fetchone()[0] == "skipped_locked"


def test_failed_fetch_never_deactivates_active_launches(db_conn: psycopg.Connection) -> None:
    reset_test_tables(db_conn)

    res1 = sync_launches(
        db_conn,
        source="ll2_fail_test",
        fetch_fn=lambda: fetch_launches_file(RUN1_PATH),
        complete_feed=True,
    )
    assert res1.inserted == 4

    def _broken_fetch():
        raise FetchRetryExhaustedError("Simulated upstream outage 503")

    res_fail = sync_launches(
        db_conn,
        source="ll2_fail_test",
        fetch_fn=_broken_fetch,
        complete_feed=True,
        raise_on_error=False,
    )
    assert res_fail.status == "failed"
    assert "503" in (res_fail.error_message or "")

    with db_conn.cursor() as cur:
        cur.execute("select count(*) from public.launches where is_active = true")
        assert cur.fetchone()[0] == 4


def test_fetcher_retries_429_and_5xx_with_backoff_and_jitter() -> None:
    attempts = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "2"}, text="Rate limited")
        if attempts == 2:
            return httpx.Response(503, text="Upstream temporarily unavailable")
        return httpx.Response(200, json={"results": [{"id": "ok-1"}]})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        results = fetch_launches_http(
            "https://lldev.thespacedevs.com/2.3.0/launches/upcoming/",
            max_retries=3,
            base_delay=1.0,
            jitter=0.25,
            client=client,
            sleep_fn=sleeps.append,
            rng=lambda _a, b: b,
        )

    assert attempts == 3
    assert results == [{"id": "ok-1"}]
    # Attempt 1: 429 Retry-After=2 + 0.25 jitter = 2.25
    # Attempt 2: 503 base_delay * 2^1 + 0.25 jitter = 2.25
    assert sleeps == [2.25, 2.25]


def test_fetcher_stops_immediately_on_4xx_and_raises_after_exhausted_5xx() -> None:
    calls_403 = 0
    sleeps_403: list[float] = []

    def handler_403(request: httpx.Request) -> httpx.Response:
        nonlocal calls_403
        calls_403 += 1
        return httpx.Response(403, text="Forbidden")

    with httpx.Client(transport=httpx.MockTransport(handler_403)) as client:
        with pytest.raises(FetchFatalError):
            fetch_launches_http(
                "https://ll.thespacedevs.com/2.3.0/launches/upcoming/",
                max_retries=4,
                client=client,
                sleep_fn=sleeps_403.append,
            )

    assert calls_403 == 1
    assert sleeps_403 == []

    # Repeated 502 exhausts retries cleanly
    calls_502 = 0
    sleeps_502: list[float] = []

    def handler_502(request: httpx.Request) -> httpx.Response:
        nonlocal calls_502
        calls_502 += 1
        return httpx.Response(502, text="Bad Gateway")

    with httpx.Client(transport=httpx.MockTransport(handler_502)) as client:
        with pytest.raises(FetchRetryExhaustedError):
            fetch_launches_http(
                "https://ll.thespacedevs.com/2.3.0/launches/upcoming/",
                max_retries=2,
                base_delay=0.5,
                jitter=0.0,
                client=client,
                sleep_fn=sleeps_502.append,
            )

    assert calls_502 == 3
    assert sleeps_502 == [0.5, 1.0]
