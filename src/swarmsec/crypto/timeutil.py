"""UTC timestamp helpers for STIX 2.1 objects and SwarmSec envelopes.

Aware datetimes already include ``+00:00`` in ``isoformat()``. Appending a
literal ``Z`` produces invalid values such as ``2026-01-01T00:00:00+00:00Z``.
These helpers always emit valid RFC 3339 / ISO 8601 Zulu strings and parse
both Zulu and offset formats safely.
"""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO 8601 Zulu string."""
    return format_utc(datetime.now(UTC))


def format_utc(dt: datetime) -> str:
    """Format a datetime as a UTC ISO 8601 Zulu string (trailing ``Z``)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat().replace("+00:00", "Z")


def parse_iso8601(value: str) -> datetime:
    """Parse an ISO 8601 timestamp string into a UTC timezone-aware datetime.

    Accepts trailing ``Z``, explicit offsets, and defensively normalizes legacy
    malformed ``+00:00Z`` strings.
    """
    text = value.strip()
    if text.endswith("+00:00Z") or text.endswith("-00:00Z"):
        text = text[:-1]
    elif text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
