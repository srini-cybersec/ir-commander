"""Parser base classes and the artifact-detection registry.

Each artifact parser implements :class:`ArtifactParser`. The :func:`detect`
helper sniffs a file's first lines to pick the best parser, so users can point
IR-Commander at a directory of mixed evidence and let it sort things out.
"""

from __future__ import annotations

import abc
from collections.abc import Iterator
from datetime import datetime

from ..models import Event

#: Number of leading lines sampled when auto-detecting an artifact type.
SNIFF_LINES = 40


class ArtifactParser(abc.ABC):
    """Abstract base for all artifact parsers."""

    #: Stable identifier recorded on every produced event.
    name: str = "base"
    #: Human-readable description for ``ir-commander parsers``.
    description: str = ""

    def __init__(
        self, assume_year: int, utc_offset_hours: int = 0, host: str = ""
    ) -> None:
        self.assume_year = assume_year
        self.utc_offset_hours = utc_offset_hours
        self.host = host

    @abc.abstractmethod
    def sniff(self, sample: list[str]) -> float:
        """Return a confidence score in ``[0, 1]`` that ``sample`` matches.

        ``sample`` is the first :data:`SNIFF_LINES` non-empty lines of a file.
        A score of ``0`` means "definitely not mine".
        """

    @abc.abstractmethod
    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        """Yield :class:`Event` objects from numbered ``(line_no, text)`` pairs."""

    def host_label(self, fallback: str) -> str:
        """Return the configured host override or ``fallback``."""
        return self.host or fallback


def read_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_no, line)`` for non-empty, right-stripped lines."""
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\n")
        if line.strip():
            yield idx, line


def sample_lines(text: str, limit: int = SNIFF_LINES) -> list[str]:
    """Return up to ``limit`` non-empty lines for detection sniffing."""
    out: list[str] = []
    for _, line in read_lines(text):
        out.append(line)
        if len(out) >= limit:
            break
    return out


def make_event(
    timestamp: datetime | None,
    source: str,
    message: str,
    raw: str,
    *,
    host: str = "",
    fields: dict[str, object] | None = None,
    path: str = "",
    line_no: int = 0,
) -> Event:
    """Construct an :class:`Event` with sensible defaults."""
    return Event(
        timestamp=timestamp,
        source=source,
        message=message,
        raw=raw,
        host=host,
        fields=dict(fields or {}),
        path=path,
        line_no=line_no,
    )
