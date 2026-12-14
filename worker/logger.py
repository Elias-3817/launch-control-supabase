"""Structured JSON logger that automatically masks PII (emails, phones, personal fields)."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

# Matches standard email addresses
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Matches international phone numbers (+254 712 345 678, +33-6-12-34-56-78, +15551234567)
INTL_PHONE_RE = re.compile(
    r"(?<![\w])\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,5}(?![\w])"
)

# Matches formatted local phone numbers ((555) 123-4567, 0712-345-678, 555.123.4567)
# without accidentally catching ISO dates (2026-12-14) or UUID segments.
LOCAL_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\(\d{2,4}\)\s*|\d{3,4}[\s.-])\d{3}[\s.-]\d{3,4}(?![\w-])"
)

# Structured keys whose values are always redacted before log emission
SENSITIVE_KEYS = frozenset(
    {
        "email",
        "user_email",
        "phone",
        "phone_number",
        "display_name",
        "full_name",
        "first_name",
        "last_name",
        "name",
        "password",
        "token",
        "access_token",
        "secret",
        "authorization",
    }
)


def mask_pii_text(text: str) -> str:
    """Replace emails and phone numbers in free text with safe redaction tokens."""
    masked = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    masked = INTL_PHONE_RE.sub("[REDACTED_PHONE]", masked)
    masked = LOCAL_PHONE_RE.sub("[REDACTED_PHONE]", masked)
    return masked


def mask_pii_value(value: Any, *, key: str | None = None) -> Any:
    """Recursively mask PII inside dicts, lists, and strings."""
    if key is not None and key.lower() in SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, str):
        return mask_pii_text(value)
    if isinstance(value, dict):
        return {k: mask_pii_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_pii_value(item) for item in value]
    if isinstance(value, tuple):
        return [mask_pii_value(item) for item in value]
    return value


class PIIMaskingJSONFormatter(logging.Formatter):
    """Formats log records as single-line JSON with automatic PII scrubbing."""

    _RESERVED = frozenset(
        {
            "name",
            "msg",
            "args",
            "levelname",
            "levelno",
            "pathname",
            "filename",
            "module",
            "exc_info",
            "exc_text",
            "stack_info",
            "lineno",
            "funcName",
            "created",
            "msecs",
            "relativeCreated",
            "thread",
            "threadName",
            "processName",
            "process",
            "taskName",
            "message",
            "asctime",
        }
    )

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": mask_pii_text(raw_message),
        }

        extra_fields = {
            k: mask_pii_value(v, key=k)
            for k, v in record.__dict__.items()
            if k not in self._RESERVED and not k.startswith("_")
        }
        if extra_fields:
            payload["extra"] = extra_fields

        if record.exc_info:
            payload["exception"] = mask_pii_text(self.formatException(record.exc_info))

        return json.dumps(payload, default=str, ensure_ascii=False)


def get_logger(name: str = "launch_control.worker", level: int = logging.INFO) -> logging.Logger:
    """Return a structured logger configured with PIIMaskingJSONFormatter."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(PIIMaskingJSONFormatter())
        logger.addHandler(handler)
        logger.propagate = False
    return logger
