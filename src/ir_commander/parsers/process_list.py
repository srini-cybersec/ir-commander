"""Parser for process-listing snapshots (``ps aux`` / ``ps -ef`` output).

A process snapshot is a point-in-time artifact, so events carry no per-row
timestamp. The detection engine inspects the command column for suspicious
execution patterns (reverse shells, interpreters spawned from web servers...).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Event
from .base import ArtifactParser, make_event

# ps aux: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
_PS_AUX = re.compile(
    r"^(?P<user>\S+)\s+(?P<pid>\d+)\s+[\d.]+\s+[\d.]+\s+\d+\s+\d+\s+"
    r"\S+\s+\S+\s+\S+\s+\S+\s+(?P<cmd>.+)$"
)
# ps -ef: UID PID PPID C STIME TTY TIME CMD
_PS_EF = re.compile(
    r"^(?P<user>\S+)\s+(?P<pid>\d+)\s+(?P<ppid>\d+)\s+\d+\s+\S+\s+"
    r"\S+\s+\S+\s+(?P<cmd>.+)$"
)


class ProcessListParser(ArtifactParser):
    """Parse ``ps aux`` / ``ps -ef`` snapshots into process events."""

    name = "process_list"
    description = "Process listing snapshot (ps aux / ps -ef)"

    def sniff(self, sample: list[str]) -> float:
        if not sample:
            return 0.0
        header = sample[0].upper()
        if (
            "PID" in header
            and "COMMAND" in header
            and ("%CPU" in header or "PPID" in header or "TTY" in header)
        ):
            return 0.95
        rows = sum(1 for line in sample if _PS_AUX.match(line) or _PS_EF.match(line))
        return min(0.8, rows / max(1, len(sample))) if rows >= 2 else 0.0

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        for line_no, text in lines:
            upper = text.upper()
            if upper.lstrip().startswith(("USER", "UID")) and "PID" in upper:
                continue  # header row
            m = _PS_AUX.match(text) or _PS_EF.match(text)
            if not m:
                continue
            cmd = m.group("cmd").strip()
            fields: dict[str, object] = {
                "kind": "process",
                "user": m.group("user"),
                "pid": m.group("pid"),
                "command": cmd,
            }
            if "ppid" in m.groupdict() and m.group("ppid"):
                fields["ppid"] = m.group("ppid")
            yield make_event(
                None,
                self.name,
                f'process {m.group("pid")} ({m.group("user")}): {cmd}',
                text,
                host=self.host_label(""),
                fields=fields,
                path=path,
                line_no=line_no,
            )
