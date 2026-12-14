# Launch Control — Supabase & Postgres Backend

[![CI](https://github.com/Elias-3817/launch-control-supabase/actions/workflows/ci.yml/badge.svg)](https://github.com/Elias-3817/launch-control-supabase/actions/workflows/ci.yml)

Production-grade Supabase and Postgres backend for tracking live global rocket launches (SpaceX, NASA, Rocket Lab, ESA, Arianespace) from [The Space Devs Launch Library 2](https://thespacedevs.com/llapi).

Built to demonstrate four real-world backend concerns end to end on local Supabase and CI:

1. **Strict Postgres Row-Level Security (RLS)** on every table, backed by automated isolation tests.
2. **A resilient Python sync worker** with advisory locks, rate-limit retries (`429`/`5xx`), in-batch deduplication, hash-based write skipping, bad-row quarantine, and safe soft-hiding of scrubbed launches.
3. **Practical EU GDPR lifecycle** — consent history, user JSON export, clean account erasure with anonymous receipts, and automatic PII masking in logs.
4. **A 60-second SQL audit script** ([scripts/audit_supabase.sql](scripts/audit_supabase.sql)) for spotting security and indexing gaps in AI-written Supabase backends on Day 1.

---

## Architecture

```mermaid
flowchart LR
    LL2["Launch Library 2 API<br/>(SpaceX, NASA, Rocket Lab, ESA)"]
    CLI["Python Sync Worker<br/>(fetcher + Pydantic + advisory lock)"]
    PG[("Supabase Postgres 17<br/>(RLS enforced on every table)")]
    QUAR["sync_quarantine + sync_runs<br/>(service_role only)"]
    API["Supabase PostgREST + GoTrue Auth<br/>(JWT + anon / authenticated roles)"]
    USER["Signed-in User<br/>(watchlists, alerts, GDPR export/delete)"]

    LL2 -->|"HTTP GET + 429/5xx backoff"| CLI
    CLI -->|"valid rows (payload_hash upsert)"| PG
    CLI -->|"corrupt rows"| QUAR
    USER -->|"JWT"| API
    API -->|"RLS checks (select auth.uid())"| PG
```

---

## Repository Layout

```text
launch-control-supabase/
├── supabase/
│   ├── config.jsonc                    # Local Supabase stack config (Postgres 17)
│   ├── seed.sql                        # 2 test users (Alice, Bob) + 4 core space agencies
│   └── migrations/
│       ├── 0001_core_schema.sql        # profiles, agencies, launches, user_watchlists, user_alert_rules, consent_records
│       ├── 0002_sync_pipeline.sql      # sync_runs, sync_quarantine, deletion_receipts
│       ├── 0003_rls_policies.sql       # RLS enabled on all 9 tables + tight policies + FK/policy indexes
│       └── 0004_gdpr_functions.sql     # export_user_data(), delete_user_account() (search_path hardened)
├── worker/
│   ├── schemas.py                      # Strict Pydantic v2 validation + canonical SHA-256 payload_hash
│   ├── fetcher.py                      # LL2 HTTP & file fetcher with timeouts, 429/5xx backoff + jitter, immediate 4xx stop
│   ├── syncer.py                       # Advisory lock + batch dedupe + hash-skip upsert + quarantine + safe soft-hide
│   ├── logger.py                       # Structured JSON logger masking emails, phone numbers, and personal keys
│   └── cli.py                          # CLI: --dev, --live, or --file snapshot sync
├── scripts/
│   └── audit_supabase.sql              # 60-second security & performance audit for Supabase backends
├── sample_feeds/
│   ├── messy_launches_run1.json        # Real LL2 shape + duplicate ID + missing ID + inverted window + broken URL
│   └── messy_launches_run2.json        # Delayed Falcon 9 (+4h) + unchanged missions + 1 scrubbed ESA launch
├── tests/
│   ├── test_rls_isolation.py           # AI-backend RLS guard, anon lockout, User A vs User B, read-only catalog
│   ├── test_launch_sync.py             # Dedupe, quarantine, hash-skip, soft-hide, advisory lock, 429/5xx/4xx retries
│   └── test_gdpr_lifecycle.py          # Consent grant/withdraw, JSON export, account erasure, PII log masking
└── .github/workflows/ci.yml            # Boots local Supabase, runs migrations, pytest, and SQL audit on every push
```

---

## Quick Start (Local Supabase)

**Prerequisites:** Docker, [Supabase CLI](https://supabase.com/docs/guides/cli), Python 3.11+.

```bash
# 1. Start local Supabase (Postgres 17 + GoTrue Auth + PostgREST + Studio)
supabase start

# 2. Apply migration (if already run) 0001–0004 and seed.sql cleanly from scratch
supabase db reset

# 3. Create a Python virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 4. Run the full offline test suite (RLS + sync engine + GDPR)
pytest
```

---

## Running the Sync Worker

### Offline (deterministic snapshots — zero network calls)

```bash
python -m worker.cli --file sample_feeds/messy_launches_run1.json
python -m worker.cli --file sample_feeds/messy_launches_run2.json
```

### Live against Launch Library 2 (no API key needed)

```bash
# Dev endpoint (no strict rate limit — great for testing)
python -m worker.cli --dev --limit 15

# Production endpoint (free tier: 15 requests/hour — exercises real 429 handling)
python -m worker.cli --live --limit 15
```

### Sample Live Run Output

Running `--dev --limit 15` twice back-to-back proves idempotent hash-skipping (zero wasted `UPDATE` writes on the second run):

```json
// First live run
{
  "source": "ll2_dev",
  "status": "succeeded",
  "fetched": 15,
  "inserted": 15,
  "updated": 0,
  "unchanged": 0,
  "quarantined": 0,
  "deactivated": 0,
  "duration_ms": 3879
}

// Immediate second live run — all 15 rows skipped with zero writes
{
  "source": "ll2_dev",
  "status": "succeeded",
  "fetched": 15,
  "inserted": 0,
  "updated": 0,
  "unchanged": 15,
  "quarantined": 0,
  "deactivated": 0,
  "duration_ms": 829
}
```

Synced upcoming missions visible in Postgres as of Dec 14th 2026:

```text
                       agency                       |                launch                 | status |      net_utc
----------------------------------------------------+---------------------------------------+--------+-------------------
 SpaceX                                             | Falcon 9 Block 5 | USSF-321           | Go     | 2026-12-14 02:10Z
 China Aerospace Science and Technology Corporation | Long March 12 | SatNet LEO Group TBD? | Go     | 2026-12-14 07:25Z
 Rocket Lab                                         | Electron | BlackSky Gen-3 6           | Go     | 2026-12-14 12:00Z
 Rocket Lab                                         | HASTE | Blizzard                      | Go     | 2026-12-15 17:30Z
 SpaceX                                             | Falcon 9 Block 5 | USSF-491           | Go     | 2026-12-17 02:21Z
 Arianespace                                        | Ariane 62 | Metop-SG B1               | Go     | 2026-12-18 00:36Z
```

---

## 60-Second Supabase Audit Script

Run [scripts/audit_supabase.sql](scripts/audit_supabase.sql) against any Supabase Postgres database to catch the five most common security and performance mistakes in AI-generated schemas:

```bash
psql "postgresql://postgres:postgres@127.0.0.1:54322/postgres" \
  -v ON_ERROR_STOP=1 \
  -f scripts/audit_supabase.sql
```

Output against this repository's schema:

```text
--- SCORECARD SUMMARY ---
                 check_name                  | issue_count | status
---------------------------------------------+-------------+--------
 1. Public tables missing RLS                |           0 | PASS
 2. Wide-open RLS policies (writes/private)  |           0 | PASS
 3. Foreign keys missing covering index      |           0 | PASS
 4. SECURITY DEFINER missing SET search_path |           0 | PASS
 5. Duplicate indexes in public              |           0 | PASS
```

---

## Key Design Decisions & Tradeoffs

- **RLS + explicit `REVOKE` (defense in depth):** Every table in `public` enables RLS (`0003_rls_policies.sql`). Operational tables (`sync_runs`, `sync_quarantine`, `deletion_receipts`) have zero policies for `anon` or `authenticated` *and* explicit `REVOKE ALL`, so even if a future migration accidentally adds a permissive policy, role grants still block access.
- **`(select auth.uid())` initPlan caching:** Wrapping `auth.uid()` in a scalar subquery lets Postgres evaluate the caller's UID once per query instead of once per scanned row, paired with covering indexes on every foreign key and `user_id` column.
- **Zero-write hash skipping:** `launches` stores a canonical SHA-256 `payload_hash` and uses `ON CONFLICT ... DO UPDATE ... WHERE launches.payload_hash IS DISTINCT FROM EXCLUDED.payload_hash`. Identical payloads do not churn heap tuples, WAL, or `updated_at`.
- **Safe soft-deactivation:** Scrubbed launches are marked `is_active = false` rather than deleted, keeping users' `user_watchlists` intact while hiding cancelled launches from public queries. Deactivation runs **only** after a complete successful fetch with valid records — a failed or partial fetch never touches active launches.
- **Bad-row quarantine:** Invalid upstream records (missing IDs, `window_end < window_start`, malformed URLs) are recorded in `sync_quarantine` with the exact Pydantic validation error and raw JSON instead of crashing the whole batch.

---

## EU GDPR & Data Residency Notes

- **Right of Access:** Authenticated callers run `SELECT public.export_user_data()` to receive their profile, watchlists, alert rules, and consent records as JSON, strictly scoped to `auth.uid()`.
- **Right to Erasure:** Authenticated callers run `SELECT public.delete_user_account()`, which removes their rows across all private tables and `auth.users`, then stores an anonymous receipt in `deletion_receipts` keyed only by a domain-separated SHA-256 hash (`launch-control-erasure:<uid>`). No email, phone number, name, or raw UUID remains.
- **PII-safe logging:** [worker/logger.py](worker/logger.py) automatically masks email addresses, international/local phone numbers, and personal structured keys before log output while keeping technical IDs (launch UUIDs and ISO timestamps) intact for debugging.
