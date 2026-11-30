"""Baysöz Labs <baysozlabs@proton.me> — primitive parser tests."""

from __future__ import annotations

from datetime import datetime, timezone

from baysoz_certlattice.cron import iter_window_starts, load_timezone, parse_cron
from baysoz_certlattice.durations import format_seconds, parse_go_duration

UTC = timezone.utc


def test_go_duration_parsing() -> None:
    assert parse_go_duration("1h30m") == 5400.0
    assert parse_go_duration("2160h") == 7776000.0
    assert parse_go_duration("30m") == 1800.0
    assert parse_go_duration("bad") is None
    assert parse_go_duration("-1h") is None
    assert format_seconds(5400.0) == "90m"


def test_cron_field_parsing_and_steps() -> None:
    expression = parse_cron("*/15 2 1,15 * 1-5")
    assert expression is not None
    assert 0 in expression.fields[0]
    assert 15 in expression.fields[0]
    assert 45 in expression.fields[0]
    assert 2 in expression.fields[1]
    assert 1 in expression.fields[2]
    assert 15 in expression.fields[2]
    assert parse_cron("* * * *") is None
    assert parse_cron("61 * * * *") is None


def test_cron_occurrence_enumeration() -> None:
    expression = parse_cron("0 3 * * *")
    zone = load_timezone("UTC")
    assert expression is not None and zone is not None
    starts = iter_window_starts(
        expression,
        zone,
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 1, 3, tzinfo=UTC),
    )
    assert [item.isoformat() for item in starts] == [
        "2026-01-01T03:00:00+00:00",
        "2026-01-02T03:00:00+00:00",
    ]


def test_invalid_timezone_is_rejected() -> None:
    assert load_timezone("Europe/London") is not None
    assert load_timezone("Mars/Olympus") is None
