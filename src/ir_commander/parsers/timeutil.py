"""Timestamp parsing helpers shared across artifact parsers.

Forensic artifacts use a frustrating variety of time formats. These helpers
centralize parsing so the rest of the codebase can work with timezone-aware
:class:`datetime.datetime` objects. Functions are pure and accept an explicit
``assume_year`` so callers (and tests) get deterministic behavior for formats
that omit the year, such as classic syslog.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# "Jun 15 11:48:23" or "Jun  5 11:48:23" (single-digit day padded with space).
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)

# ISO-8601 / RFC3339, optionally with fractional seconds and timezone.
_ISO_RE = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ]"
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:\.\d+)?(?P<tz>Z|[+-]\d{2}:?\d{2})?"
)

# Common Log Format / Combined: "10/Oct/2000:13:55:36 -0700".
_CLF_RE = re.compile(
    r"(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):"
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})\s*"
    r"(?P<tz>[+-]\d{4})?"
)


def _tz_from_offset(text: str | None) -> timezone:
    """Convert an offset string (``+0530``/``+05:30``/``Z``) to a tzinfo."""
    if not text or text == "Z":
        return UTC
    sign = 1 if text[0] == "+" else -1
    digits = text[1:].replace(":", "")
    hours = int(digits[0:2])
    minutes = int(digits[2:4]) if len(digits) >= 4 else 0
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def parse_syslog_ts(
    line: str, assume_year: int, utc_offset_hours: int = 0
) -> datetime | None:
    """Parse a leading classic-syslog timestamp.

    Syslog omits the year and timezone; ``assume_year`` supplies the year and
    ``utc_offset_hours`` records the host's offset so events normalize onto a
    single UTC timeline.
    """
    match = _SYSLOG_RE.match(line)
    if not match:
        return None
    try:
        return datetime(
            year=assume_year,
            month=_MONTHS[match.group("mon")],
            day=int(match.group("day")),
            hour=int(match.group("h")),
            minute=int(match.group("m")),
            second=int(match.group("s")),
            tzinfo=timezone(timedelta(hours=utc_offset_hours)),
        )
    except (KeyError, ValueError):
        return None


def parse_iso_ts(text: str) -> datetime | None:
    """Parse a leading ISO-8601 / RFC3339 timestamp."""
    match = _ISO_RE.match(text.strip())
    if not match:
        return None
    try:
        return datetime(
            int(match.group("y")),
            int(match.group("mo")),
            int(match.group("d")),
            int(match.group("h")),
            int(match.group("mi")),
            int(match.group("s")),
            tzinfo=_tz_from_offset(match.group("tz")),
        )
    except ValueError:
        return None


def parse_clf_ts(text: str) -> datetime | None:
    """Parse a Common/Combined Log Format timestamp anywhere in ``text``."""
    match = _CLF_RE.search(text)
    if not match:
        return None
    try:
        return datetime(
            int(match.group("y")),
            _MONTHS[match.group("mon")],
            int(match.group("d")),
            int(match.group("h")),
            int(match.group("mi")),
            int(match.group("s")),
            tzinfo=_tz_from_offset(match.group("tz")),
        )
    except (KeyError, ValueError):
        return None


def parse_epoch(text: str) -> datetime | None:
    """Parse a Unix epoch timestamp (seconds, 10-digit)."""
    candidate = text.strip()
    if not candidate.isdigit() or len(candidate) not in (10, 13):
        return None
    value = int(candidate)
    if len(candidate) == 13:
        value //= 1000
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
