"""Strict Pydantic v2 schemas for Launch Library 2 (v2.3.0) payloads."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _clean_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_http_url(url: str) -> str:
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid webcast URL scheme: {cleaned!r}")
    if not parsed.netloc or " " in parsed.netloc or ("." not in parsed.netloc and parsed.hostname != "localhost"):
        raise ValueError(f"Invalid webcast URL host: {cleaned!r}")
    return cleaned


class AgencyPayload(BaseModel):
    """Normalized launch service provider from Launch Library 2."""

    model_config = ConfigDict(extra="ignore")

    external_agency_id: int = Field(..., gt=0)
    name: str = Field(..., min_length=1)
    abbrev: str | None = None
    agency_type: str | None = None
    country_code: str | None = None

    @field_validator("name")
    @classmethod
    def _strip_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Agency name cannot be blank")
        return cleaned

    @classmethod
    def from_ll2(cls, raw: Any) -> "AgencyPayload":
        if not isinstance(raw, dict):
            raise ValueError("launch_service_provider must be an object")

        raw_type = raw.get("type")
        if isinstance(raw_type, dict):
            agency_type = _clean_optional_str(raw_type.get("name"))
        else:
            agency_type = _clean_optional_str(raw_type)

        raw_country = raw.get("country")
        country_code: str | None = None
        if isinstance(raw_country, str):
            country_code = _clean_optional_str(raw_country)
        elif isinstance(raw_country, dict):
            country_code = _clean_optional_str(
                raw_country.get("alpha_3_code") or raw_country.get("name")
            )
        elif isinstance(raw_country, list) and raw_country:
            first = raw_country[0]
            if isinstance(first, dict):
                country_code = _clean_optional_str(
                    first.get("alpha_3_code") or first.get("name")
                )
            elif isinstance(first, str):
                country_code = _clean_optional_str(first)

        return cls(
            external_agency_id=raw.get("id"),
            name=raw.get("name") or "",
            abbrev=_clean_optional_str(raw.get("abbrev")),
            agency_type=agency_type,
            country_code=country_code,
        )


class LaunchPayload(BaseModel):
    """Strict validated launch record ready for Postgres upsert."""

    model_config = ConfigDict(extra="ignore")

    external_launch_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    slug: str | None = None
    agency: AgencyPayload
    mission_name: str | None = None
    mission_type: str | None = None
    orbit_name: str | None = None
    pad_name: str | None = None
    location_name: str | None = None
    net: datetime | None = None
    window_start: datetime | None = None
    window_end: datetime | None = None
    status_name: str = Field(..., min_length=1)
    status_abbrev: str | None = None
    webcast_url: str | None = None
    webcast_live: bool = False

    @field_validator("external_launch_id", "name", "status_name")
    @classmethod
    def _non_empty_text(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned

    @field_validator("net", "window_start", "window_end", mode="after")
    @classmethod
    def _ensure_utc(cls, v: datetime | None) -> datetime | None:
        return _normalize_utc(v)

    @field_validator("webcast_url")
    @classmethod
    def _check_webcast_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_http_url(v)

    @model_validator(mode="after")
    def _check_window_order(self) -> "LaunchPayload":
        if self.window_start and self.window_end and self.window_end < self.window_start:
            raise ValueError(
                f"window_end ({self.window_end.isoformat()}) is earlier than "
                f"window_start ({self.window_start.isoformat()})"
            )
        return self

    def compute_payload_hash(self) -> str:
        """Deterministic SHA-256 hash over normalized launch fields to skip unchanged writes."""
        canonical = {
            "external_launch_id": self.external_launch_id,
            "external_agency_id": self.agency.external_agency_id,
            "name": self.name,
            "slug": self.slug,
            "mission_name": self.mission_name,
            "mission_type": self.mission_type,
            "orbit_name": self.orbit_name,
            "pad_name": self.pad_name,
            "location_name": self.location_name,
            "net": self.net.isoformat() if self.net else None,
            "window_start": self.window_start.isoformat() if self.window_start else None,
            "window_end": self.window_end.isoformat() if self.window_end else None,
            "status_name": self.status_name,
            "status_abbrev": self.status_abbrev,
            "webcast_url": self.webcast_url,
            "webcast_live": self.webcast_live,
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def from_ll2(cls, raw: Any) -> "LaunchPayload":
        if not isinstance(raw, dict):
            raise ValueError("Launch entry must be a JSON object")

        raw_status = raw.get("status")
        if not isinstance(raw_status, dict):
            raise ValueError("status must be an object with a name")

        mission = raw.get("mission") if isinstance(raw.get("mission"), dict) else {}
        orbit = mission.get("orbit") if isinstance(mission.get("orbit"), dict) else {}
        pad = raw.get("pad") if isinstance(raw.get("pad"), dict) else {}
        location = pad.get("location") if isinstance(pad.get("location"), dict) else {}

        # Extract webcast_url from direct field or first vid_urls entry.
        # If a webcast URL is provided in the feed, validate it strictly so broken URLs
        # get quarantined instead of silently dropped.
        webcast_url: str | None = None
        if raw.get("webcast_url") is not None:
            webcast_url = str(raw["webcast_url"])
        else:
            vid_urls = raw.get("vid_urls")
            if isinstance(vid_urls, list) and vid_urls:
                first_vid = vid_urls[0]
                if isinstance(first_vid, dict) and first_vid.get("url") is not None:
                    webcast_url = str(first_vid["url"])
                elif isinstance(first_vid, str):
                    webcast_url = first_vid

        raw_id = raw.get("id")
        if raw_id is None:
            raise ValueError("Missing required launch id")

        return cls(
            external_launch_id=str(raw_id),
            name=str(raw.get("name") or ""),
            slug=_clean_optional_str(raw.get("slug")),
            agency=AgencyPayload.from_ll2(raw.get("launch_service_provider")),
            mission_name=_clean_optional_str(mission.get("name")),
            mission_type=_clean_optional_str(mission.get("type")),
            orbit_name=_clean_optional_str(orbit.get("name")),
            pad_name=_clean_optional_str(pad.get("name")),
            location_name=_clean_optional_str(location.get("name")),
            net=raw.get("net"),
            window_start=raw.get("window_start"),
            window_end=raw.get("window_end"),
            status_name=str(raw_status.get("name") or ""),
            status_abbrev=_clean_optional_str(raw_status.get("abbrev")),
            webcast_url=webcast_url,
            webcast_live=bool(raw.get("webcast_live", False)),
        )
