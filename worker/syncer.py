"""Resilient Postgres sync engine for Launch Library 2.

Key guarantees:
  1. Single-flight execution per source via Postgres advisory locks (no overlapping cron clashes).
  2. Strict Pydantic validation with broken rows routed to public.sync_quarantine.
  3. In-batch deduplication by (external_agency_id, external_launch_id).
  4. Fingerprint-based upsert (WHERE payload_hash IS DISTINCT FROM EXCLUDED.payload_hash)
     so identical records incur zero wasted UPDATE writes.
  5. Soft-deactivation (is_active = false) of missing/scrubbed launches ONLY after a complete
     successful fetch (never after a partial or failed fetch), preserving user watchlists.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable
from uuid import UUID

import psycopg
from pydantic import ValidationError

from worker.logger import get_logger
from worker.schemas import LaunchPayload

logger = get_logger("launch_control.syncer")


@dataclass
class SyncResult:
    run_id: str
    source: str
    status: str
    fetched: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    quarantined: int = 0
    deactivated: int = 0
    duration_ms: int = 0
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def lock_key_for_source(source: str) -> str:
    return f"launch_control_sync:{source}"


def _upsert_agency(cur: psycopg.Cursor[Any], launch: LaunchPayload) -> int:
    agency = launch.agency
    cur.execute(
        """
        insert into public.agencies (
          external_agency_id,
          name,
          abbrev,
          agency_type,
          country_code
        )
        values (%s, %s, %s, %s, %s)
        on conflict (external_agency_id) do update
        set
          name = excluded.name,
          abbrev = excluded.abbrev,
          agency_type = excluded.agency_type,
          country_code = excluded.country_code
        where
          public.agencies.name is distinct from excluded.name
          or public.agencies.abbrev is distinct from excluded.abbrev
          or public.agencies.agency_type is distinct from excluded.agency_type
          or public.agencies.country_code is distinct from excluded.country_code
        returning id
        """,
        (
            agency.external_agency_id,
            agency.name,
            agency.abbrev,
            agency.agency_type,
            agency.country_code,
        ),
    )
    row = cur.fetchone()
    if row is not None:
        return int(row[0])

    cur.execute(
        "select id from public.agencies where external_agency_id = %s",
        (agency.external_agency_id,),
    )
    existing = cur.fetchone()
    assert existing is not None
    return int(existing[0])


def sync_launches(
    conn: psycopg.Connection[Any],
    *,
    source: str,
    raw_items: list[dict[str, Any]] | None = None,
    fetch_fn: Callable[[], list[dict[str, Any]]] | None = None,
    complete_feed: bool = True,
    raise_on_error: bool = False,
) -> SyncResult:
    """Execute one guarded sync run against Supabase Postgres."""
    if raw_items is None and fetch_fn is None:
        raise ValueError("Provide either raw_items or fetch_fn")

    t0 = time.monotonic()
    lock_name = lock_key_for_source(source)

    with conn.cursor() as cur:
        cur.execute("select pg_try_advisory_lock(hashtext(%s))", (lock_name,))
        acquired = bool(cur.fetchone()[0])

    if not acquired:
        with conn.cursor() as cur:
            cur.execute(
                """
                insert into public.sync_runs (source, status, finished_at, duration_ms)
                values (%s, 'skipped_locked', now(), 0)
                returning id
                """,
                (source,),
            )
            run_id = str(cur.fetchone()[0])
        conn.commit()
        logger.info("Skipped sync run because advisory lock is already held", extra={"source": source, "run_id": run_id})
        return SyncResult(run_id=run_id, source=source, status="skipped_locked")

    run_id_uuid: UUID | None = None
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                insert into public.sync_runs (source, status, started_at)
                values (%s, 'running', now())
                returning id, started_at
                """,
                (source,),
            )
            run_id_uuid, run_started_at = cur.fetchone()
        conn.commit()

        # Fetch inside the guarded run so fetch failures are recorded cleanly in sync_runs
        # and NEVER trigger soft-deactivation of existing catalog rows.
        items = fetch_fn() if fetch_fn is not None else (raw_items or [])
        fetched_count = len(items)

        valid_by_key: dict[tuple[int, str], LaunchPayload] = {}
        quarantined_rows: list[tuple[str | None, str, dict[str, Any]]] = []

        for raw in items:
            try:
                parsed = LaunchPayload.from_ll2(raw)
            except (ValidationError, ValueError, TypeError) as exc:
                raw_ext_id = None
                if isinstance(raw, dict) and raw.get("id") is not None:
                    raw_ext_id = str(raw.get("id")).strip() or None
                quarantined_rows.append(
                    (raw_ext_id, str(exc), raw if isinstance(raw, dict) else {"raw": raw})
                )
                continue

            # Deduplicate inside the batch (last write wins)
            valid_by_key[(parsed.agency.external_agency_id, parsed.external_launch_id)] = parsed

        inserted_count = 0
        updated_count = 0
        unchanged_count = 0
        deactivated_count = 0
        agency_cache: dict[int, int] = {}
        seen_agency_ids: list[int] = []
        seen_external_ids: list[str] = []

        with conn.cursor() as cur:
            for ext_id, reason, raw_payload in quarantined_rows:
                cur.execute(
                    """
                    insert into public.sync_quarantine (
                      sync_run_id,
                      source,
                      external_launch_id,
                      error_reason,
                      raw_payload
                    )
                    values (%s, %s, %s, %s, %s::jsonb)
                    """,
                    (
                        run_id_uuid,
                        source,
                        ext_id,
                        reason[:1000],
                        json.dumps(raw_payload, default=str),
                    ),
                )

            for launch in valid_by_key.values():
                ext_agency_id = launch.agency.external_agency_id
                if ext_agency_id not in agency_cache:
                    agency_cache[ext_agency_id] = _upsert_agency(cur, launch)
                agency_db_id = agency_cache[ext_agency_id]

                seen_agency_ids.append(agency_db_id)
                seen_external_ids.append(launch.external_launch_id)

                payload_hash = launch.compute_payload_hash()
                cur.execute(
                    """
                    insert into public.launches (
                      agency_id,
                      external_launch_id,
                      name,
                      slug,
                      mission_name,
                      mission_type,
                      orbit_name,
                      pad_name,
                      location_name,
                      net,
                      window_start,
                      window_end,
                      status_name,
                      status_abbrev,
                      webcast_url,
                      webcast_live,
                      payload_hash,
                      is_active,
                      last_seen_at
                    )
                    values (
                      %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s
                    )
                    on conflict (agency_id, external_launch_id) do update
                    set
                      name = excluded.name,
                      slug = excluded.slug,
                      mission_name = excluded.mission_name,
                      mission_type = excluded.mission_type,
                      orbit_name = excluded.orbit_name,
                      pad_name = excluded.pad_name,
                      location_name = excluded.location_name,
                      net = excluded.net,
                      window_start = excluded.window_start,
                      window_end = excluded.window_end,
                      status_name = excluded.status_name,
                      status_abbrev = excluded.status_abbrev,
                      webcast_url = excluded.webcast_url,
                      webcast_live = excluded.webcast_live,
                      payload_hash = excluded.payload_hash,
                      is_active = true,
                      last_seen_at = excluded.last_seen_at
                    where
                      public.launches.payload_hash is distinct from excluded.payload_hash
                      or public.launches.is_active = false
                    returning (xmax = 0) as inserted
                    """,
                    (
                        agency_db_id,
                        launch.external_launch_id,
                        launch.name,
                        launch.slug,
                        launch.mission_name,
                        launch.mission_type,
                        launch.orbit_name,
                        launch.pad_name,
                        launch.location_name,
                        launch.net,
                        launch.window_start,
                        launch.window_end,
                        launch.status_name,
                        launch.status_abbrev,
                        launch.webcast_url,
                        launch.webcast_live,
                        payload_hash,
                        run_started_at,
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    unchanged_count += 1
                elif bool(row[0]):
                    inserted_count += 1
                else:
                    updated_count += 1

            # Soft-hide missing/scrubbed launches ONLY after a complete successful run
            # with at least one valid launch (prevents mass deactivation if upstream breaks schema).
            if complete_feed and seen_agency_ids:
                cur.execute(
                    """
                    update public.launches l
                    set is_active = false
                    where l.is_active = true
                      and l.last_seen_at < %s
                      and not exists (
                        select 1
                        from unnest(%s::bigint[], %s::text[]) as seen(agency_id, external_launch_id)
                        where seen.agency_id = l.agency_id
                          and seen.external_launch_id = l.external_launch_id
                      )
                    """,
                    (run_started_at, seen_agency_ids, seen_external_ids),
                )
                deactivated_count = cur.rowcount

            duration_ms = int((time.monotonic() - t0) * 1000)
            cur.execute(
                """
                update public.sync_runs
                set
                  status = 'succeeded',
                  finished_at = now(),
                  duration_ms = %s,
                  fetched_count = %s,
                  inserted_count = %s,
                  updated_count = %s,
                  unchanged_count = %s,
                  quarantined_count = %s,
                  deactivated_count = %s
                where id = %s
                """,
                (
                    duration_ms,
                    fetched_count,
                    inserted_count,
                    updated_count,
                    unchanged_count,
                    len(quarantined_rows),
                    deactivated_count,
                    run_id_uuid,
                ),
            )
        conn.commit()

        result = SyncResult(
            run_id=str(run_id_uuid),
            source=source,
            status="succeeded",
            fetched=fetched_count,
            inserted=inserted_count,
            updated=updated_count,
            unchanged=unchanged_count,
            quarantined=len(quarantined_rows),
            deactivated=deactivated_count,
            duration_ms=duration_ms,
        )
        logger.info("Launch sync completed", extra=result.to_dict())
        return result

    except Exception as exc:
        conn.rollback()
        duration_ms = int((time.monotonic() - t0) * 1000)
        err_text = str(exc)[:1000]
        if run_id_uuid is not None:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    update public.sync_runs
                    set
                      status = 'failed',
                      finished_at = now(),
                      duration_ms = %s,
                      error_message = %s
                    where id = %s
                    """,
                    (duration_ms, err_text, run_id_uuid),
                )
            conn.commit()
        logger.error(
            "Launch sync failed; active launches left untouched",
            extra={"source": source, "run_id": str(run_id_uuid), "error": err_text},
        )
        if raise_on_error:
            raise
        return SyncResult(
            run_id=str(run_id_uuid or ""),
            source=source,
            status="failed",
            duration_ms=duration_ms,
            error_message=err_text,
        )
    finally:
        try:
            with conn.cursor() as cur:
                cur.execute("select pg_advisory_unlock(hashtext(%s))", (lock_name,))
            conn.commit()
        except Exception:
            pass
