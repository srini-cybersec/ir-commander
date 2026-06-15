"""Generic syslog / messages parser.

This is the lowest-priority fallback for classic syslog-formatted files that a
more specific parser did not claim. It extracts the timestamp, host, program,
and message so the events still land on the timeline and remain searchable,
even when no structured detection applies.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Event
from .base import ArtifactParser, make_event
from .timeutil import parse_syslog_ts

_PROC_RE = re.compile(
    r"^\S+\s+\S+\s+(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)


class SyslogParser(ArtifactParser):
    """Parse generic syslog/messages lines as informational events."""

    name = "syslog"
    description = "Generic syslog / messages (fallback parser)"

    def sniff(self, sample: list[str]) -> float:
        hits = sum(
            1
            for line in sample
            if parse_syslog_ts(line, self.assume_year, self.utc_offset_hours)
        )
        if not sample:
            return 0.0
        # Deliberately low so specific parsers win ties.
        return min(0.4, hits / max(1, len(sample)) * 0.4)

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        for line_no, text in lines:
            ts = parse_syslog_ts(text, self.assume_year, self.utc_offset_hours)
            if ts is None:
                continue
            m = _PROC_RE.match(text)
            host = self.host_label(m.group("host") if m else "")
            prog = m.group("prog") if m else ""
            msg = m.group("msg") if m else text
            yield make_event(
                ts,
                self.name,
                f"{prog}: {msg}" if prog else msg,
                text,
                host=host,
                fields={"kind": "syslog", "program": prog},
                path=path,
                line_no=line_no,
            )
