"""Tests for swarmsec.crypto.timeutil — ISO 8601 UTC formatting and parsing."""

from datetime import UTC, datetime, timedelta, timezone

from swarmsec.crypto.timeutil import format_utc, parse_iso8601, utc_now_iso


def test_utc_now_iso_is_valid_zulu():
    ts = utc_now_iso()
    assert ts.endswith("Z")
    assert "+00:00Z" not in ts
    parsed = parse_iso8601(ts)
    assert parsed.tzinfo == UTC


def test_format_utc_converts_offsets():
    ist = timezone(timedelta(hours=5, minutes=30))
    dt = datetime(2026, 10, 13, 5, 30, 0, tzinfo=ist)
    assert format_utc(dt) == "2026-10-13T00:00:00Z"


def test_parse_iso8601_handles_zulu_offset_and_legacy_malformed():
    dt1 = parse_iso8601("2026-10-13T00:00:00Z")
    dt2 = parse_iso8601("2026-10-13T00:00:00+00:00")
    dt3 = parse_iso8601("2026-10-13T00:00:00+00:00Z")
    assert dt1 == dt2 == dt3 == datetime(2026, 10, 13, 0, 0, 0, tzinfo=UTC)


def test_a_time_without_a_zone_is_utc():
    assert format_utc(datetime(2026, 10, 13)) == "2026-10-13T00:00:00Z"
    assert parse_iso8601("2026-10-13T00:00:00") == datetime(2026, 10, 13, tzinfo=UTC)
