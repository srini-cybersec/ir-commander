"""Artifact parser registry and auto-detecting collection helpers."""

from __future__ import annotations

import os
from collections.abc import Iterable

from ..config import Config
from ..models import Event
from .auth_log import AuthLogParser
from .base import ArtifactParser, read_lines, sample_lines
from .net_connections import NetConnectionsParser
from .process_list import ProcessListParser
from .shell_history import ShellHistoryParser
from .syslog import SyslogParser
from .web_access import WebAccessParser

__all__ = [
    "ArtifactParser",
    "PARSER_CLASSES",
    "build_parsers",
    "detect_parser",
    "parse_text",
    "parse_file",
    "collect_events",
    "discover_files",
]

#: Registered parser classes, ordered most-specific first for tie-breaking.
PARSER_CLASSES: tuple[type[ArtifactParser], ...] = (
    AuthLogParser,
    WebAccessParser,
    ProcessListParser,
    NetConnectionsParser,
    ShellHistoryParser,
    SyslogParser,
)

#: Detection confidence below which a file is treated as unrecognized.
MIN_DETECT_SCORE = 0.3


def build_parsers(config: Config, assume_year: int) -> list[ArtifactParser]:
    """Instantiate every registered parser with the given configuration."""
    return [
        cls(
            assume_year=assume_year,
            utc_offset_hours=config.utc_offset_hours,
            host=config.host,
        )
        for cls in PARSER_CLASSES
    ]


def detect_parser(
    parsers: Iterable[ArtifactParser], text: str
) -> ArtifactParser | None:
    """Return the highest-confidence parser for ``text``, or ``None``."""
    sample = sample_lines(text)
    if not sample:
        return None
    best: ArtifactParser | None = None
    best_score = MIN_DETECT_SCORE
    for parser in parsers:
        score = parser.sniff(sample)
        if score >= best_score:
            best_score = score
            best = parser
    return best


def parse_text(
    text: str,
    config: Config,
    assume_year: int,
    path: str = "<memory>",
    force: str | None = None,
) -> list[Event]:
    """Parse raw ``text`` and return events, optionally forcing a parser name."""
    parsers = build_parsers(config, assume_year)
    if force:
        chosen = next((p for p in parsers if p.name == force), None)
        if chosen is None:
            raise ValueError(f"unknown parser: {force!r}")
    else:
        chosen = detect_parser(parsers, text)
    if chosen is None:
        return []
    return list(chosen.parse_lines(read_lines(text), path))


def parse_file(
    path: str,
    config: Config,
    assume_year: int,
    force: str | None = None,
) -> list[Event]:
    """Read and parse a single artifact file."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    return parse_text(text, config, assume_year, path=path, force=force)


def discover_files(paths: Iterable[str]) -> list[str]:
    """Expand files and directories into a sorted list of readable files."""
    found: list[str] = []
    for path in paths:
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for name in files:
                    found.append(os.path.join(root, name))
        elif os.path.isfile(path):
            found.append(path)
    return sorted(set(found))


def collect_events(
    paths: Iterable[str],
    config: Config,
    assume_year: int,
    force: str | None = None,
) -> tuple[list[Event], list[str]]:
    """Parse every discovered artifact, returning ``(events, parsed_paths)``."""
    events: list[Event] = []
    parsed: list[str] = []
    for path in discover_files(paths):
        try:
            file_events = parse_file(path, config, assume_year, force=force)
        except (OSError, UnicodeError):
            continue
        if file_events:
            events.extend(file_events)
            parsed.append(path)
    return events, parsed
