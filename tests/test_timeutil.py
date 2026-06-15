"""Tests for timestamp parsing helpers."""

from __future__ import annotations

from datetime import UTC

from ir_commander.parsers.timeutil import (
    parse_clf_ts,
    parse_epoch,
    parse_iso_ts,
    parse_syslog_ts,
)


def test_parse_syslog_ts():
    ts = parse_syslog_ts("Jun 14 02:11:01 host sshd: x", 2026)
    assert ts is not None
    assert (ts.year, ts.month, ts.day, ts.hour) == (2026, 6, 14, 2)


def test_parse_syslog_single_digit_day():
    ts = parse_syslog_ts("Jun  5 09:01:02 host x", 2025)
    assert ts is not None and ts.day == 5


def test_parse_syslog_offset():
    ts = parse_syslog_ts("Jun 14 02:00:00 host x", 2026, utc_offset_hours=2)
    assert ts.utcoffset().total_seconds() == 2 * 3600


def test_parse_syslog_invalid():
    assert parse_syslog_ts("not a syslog line", 2026) is None
    assert parse_syslog_ts("Foo 99 02:11:01 host x", 2026) is None


def test_parse_iso_ts_variants():
    assert parse_iso_ts("2026-06-14T02:11:01Z").tzinfo == UTC
    aware = parse_iso_ts("2026-06-14 02:11:01+05:30")
    assert aware.utcoffset().total_seconds() == 5.5 * 3600
    frac = parse_iso_ts("2026-06-14T02:11:01.123456-0700")
    assert frac is not None
    assert parse_iso_ts("garbage") is None


def test_parse_clf_ts():
    ts = parse_clf_ts("14/Jun/2026:02:20:00 +0000")
    assert ts is not None and ts.month == 6
    assert parse_clf_ts("nope") is None


def test_parse_epoch():
    assert parse_epoch("1718330000").year == 2024
    assert parse_epoch("1718330000123").year == 2024  # millis
    assert parse_epoch("123") is None
    assert parse_epoch("notanumber") is None
