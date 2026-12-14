"""CLI entry point for syncing Launch Library 2 data into Supabase Postgres.

Examples:
  python -m worker.cli --dev --limit 20
  python -m worker.cli --live --limit 15
  python -m worker.cli --file sample_feeds/messy_launches_run1.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import psycopg

from worker.fetcher import LL2_DEV_URL, LL2_LIVE_URL, fetch_launches_file, fetch_launches_http
from worker.syncer import sync_launches

DEFAULT_DB_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m worker.cli",
        description="Sync global rocket launches from Launch Library 2 into Supabase Postgres.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dev",
        action="store_true",
        help="Sync live from Launch Library 2 dev endpoint (lldev.thespacedevs.com).",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Sync live from Launch Library 2 production endpoint (15 req/hr free tier).",
    )
    mode.add_argument(
        "--file",
        type=str,
        help="Sync offline from a local Launch Library 2 JSON snapshot file.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Number of upcoming launches to fetch for --dev / --live (default: 20).",
    )
    parser.add_argument(
        "--no-deactivate",
        action="store_true",
        help="Skip soft-hiding launches absent from this batch (useful for partial fetches).",
    )
    parser.add_argument(
        "--db-url",
        type=str,
        default=os.environ.get("DATABASE_URL", DEFAULT_DB_URL),
        help="Postgres connection URL (default: $DATABASE_URL or local Supabase port 54322).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.file:
        source = "ll2_file"
        fetch_fn = lambda: fetch_launches_file(args.file)  # noqa: E731
    elif args.live:
        source = "ll2_live"
        fetch_fn = lambda: fetch_launches_http(LL2_LIVE_URL, limit=args.limit)  # noqa: E731
    else:
        source = "ll2_dev"
        fetch_fn = lambda: fetch_launches_http(LL2_DEV_URL, limit=args.limit)  # noqa: E731

    with psycopg.connect(args.db_url) as conn:
        result = sync_launches(
            conn,
            source=source,
            fetch_fn=fetch_fn,
            complete_feed=not args.no_deactivate,
            raise_on_error=False,
        )

    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.status in ("succeeded", "skipped_locked") else 1


if __name__ == "__main__":
    sys.exit(main())
