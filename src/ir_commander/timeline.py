"""Super-timeline construction from heterogeneous events.

Merges every parsed event into a single chronological ordering. Events without
a reliable timestamp (process/network snapshots, unstamped history) are kept
but sorted after timestamped events so they never distort the visible window.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .models import Event

#: Sentinel used to sort timestamp-less events to the end deterministically.
_FAR_FUTURE = datetime.max.replace(tzinfo=UTC)


def _sort_key(event: Event) -> tuple[datetime, str, int]:
    ts = event.timestamp or _FAR_FUTURE
    # Normalize to UTC so naive and aware stamps compare safely.
    ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    return (ts, event.source, event.line_no)


def build_timeline(events: list[Event]) -> list[Event]:
    """Return ``events`` sorted into a single chronological timeline."""
    return sorted(events, key=_sort_key)


def time_bounds(events: list[Event]) -> tuple[datetime | None, datetime | None]:
    """Return the (earliest, latest) timestamp across ``events``."""
    stamps = [e.timestamp for e in events if e.timestamp is not None]
    if not stamps:
        return None, None
    return min(stamps), max(stamps)


def source_breakdown(events: list[Event]) -> dict[str, int]:
    """Return a count of events per artifact source."""
    counts: dict[str, int] = {}
    for event in events:
        counts[event.source] = counts.get(event.source, 0) + 1
    return dict(sorted(counts.items()))
