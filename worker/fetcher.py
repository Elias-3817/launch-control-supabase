"""Resilient Launch Library 2 HTTP & file fetcher with timeouts, 429/5xx backoff, and jitter."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path
from typing import Any, Callable

import httpx

from worker.logger import get_logger

LL2_DEV_URL = "https://lldev.thespacedevs.com/2.3.0/launches/upcoming/"
LL2_LIVE_URL = "https://ll.thespacedevs.com/2.3.0/launches/upcoming/"

DEFAULT_TIMEOUT = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

logger = get_logger("launch_control.fetcher")


class FetchError(RuntimeError):
    """Base error raised when fetching upstream launch data fails."""


class FetchFatalError(FetchError):
    """Non-retryable upstream client error (e.g. 400, 401, 403, 404)."""


class FetchRetryExhaustedError(FetchError):
    """Raised after exhausting retries on 429, 5xx, or transient network errors."""


def _compute_backoff(
    *,
    attempt: int,
    base_delay: float,
    max_delay: float,
    jitter: float,
    retry_after_header: str | None = None,
    rng: Callable[[float, float], float] = random.uniform,
) -> float:
    if retry_after_header:
        try:
            parsed = float(retry_after_header.strip())
            if parsed >= 0:
                return min(parsed, max_delay) + rng(0.0, jitter)
        except ValueError:
            pass
    exp_delay = min(base_delay * (2**attempt), max_delay)
    return exp_delay + rng(0.0, jitter)


def fetch_launches_http(
    url: str = LL2_DEV_URL,
    *,
    limit: int = 20,
    max_retries: int = 4,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
    jitter: float = 0.5,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
    client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    rng: Callable[[float, float], float] = random.uniform,
) -> list[dict[str, Any]]:
    """Fetch upcoming launches from Launch Library 2 with 429/5xx backoff and immediate 4xx fail."""
    params = {"limit": limit}
    headers = {"User-Agent": "launch-control-supabase/0.1 (+https://github.com/Elias-3817/launch-control-supabase)"}

    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, headers=headers)

    try:
        last_error: str = "Unknown fetch failure"
        for attempt in range(max_retries + 1):
            try:
                response = http_client.get(url, params=params)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = f"Transport error on attempt {attempt + 1}: {exc}"
                if attempt >= max_retries:
                    raise FetchRetryExhaustedError(last_error) from exc
                delay = _compute_backoff(
                    attempt=attempt,
                    base_delay=base_delay,
                    max_delay=max_delay,
                    jitter=jitter,
                    rng=rng,
                )
                logger.warning(
                    "Transient network error fetching LL2; retrying",
                    extra={"attempt": attempt + 1, "delay_s": round(delay, 3), "error": str(exc)},
                )
                sleep_fn(delay)
                continue

            status = response.status_code
            if status == 200:
                body = response.json()
                results = body.get("results") if isinstance(body, dict) else body
                if not isinstance(results, list):
                    raise FetchFatalError("Unexpected LL2 response format: missing 'results' list")
                return results

            # Immediately stop on non-429 4xx client errors (400, 401, 403, 404, etc.)
            if 400 <= status < 500 and status != 429:
                raise FetchFatalError(
                    f"Fatal upstream HTTP {status} from {url}: {response.text[:200]}"
                )

            if status in RETRYABLE_STATUS_CODES:
                last_error = f"Upstream HTTP {status} from {url}"
                if attempt >= max_retries:
                    raise FetchRetryExhaustedError(
                        f"Exhausted {max_retries + 1} attempts: {last_error}"
                    )
                delay = _compute_backoff(
                    attempt=attempt,
                    base_delay=base_delay,
                    max_delay=max_delay,
                    jitter=jitter,
                    retry_after_header=response.headers.get("Retry-After"),
                    rng=rng,
                )
                logger.warning(
                    "Retryable HTTP status from LL2; backing off",
                    extra={
                        "status_code": status,
                        "attempt": attempt + 1,
                        "delay_s": round(delay, 3),
                        "retry_after": response.headers.get("Retry-After"),
                    },
                )
                sleep_fn(delay)
                continue

            raise FetchFatalError(f"Unexpected HTTP {status} from {url}")

        raise FetchRetryExhaustedError(last_error)
    finally:
        if owns_client:
            http_client.close()


def fetch_launches_file(path: str | Path) -> list[dict[str, Any]]:
    """Load a local Launch Library 2 JSON snapshot for offline syncs and deterministic tests."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        results = raw.get("results")
        if not isinstance(results, list):
            raise FetchFatalError(f"Snapshot {path} missing 'results' list")
        return results
    if isinstance(raw, list):
        return raw
    raise FetchFatalError(f"Snapshot {path} must be a JSON object or array")
