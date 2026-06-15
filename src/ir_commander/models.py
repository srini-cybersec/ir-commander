"""Core data models for IR-Commander.

These dataclasses form the contract between parsers, the detection engine,
the timeline builder, the scorer, and the reporters. Keeping them small and
serializable means every component speaks the same language.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class Severity(enum.Enum):
    """Ordered severity levels shared by findings and reports."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        """Numeric weight used by the incident scorer."""
        return _SEVERITY_WEIGHTS[self]

    @property
    def rank(self) -> int:
        """Ordinal rank where CRITICAL is highest (4) and INFO lowest (0)."""
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    @classmethod
    def from_name(cls, name: str) -> Severity:
        """Parse a severity from a case-insensitive name."""
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {name!r}") from exc


_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 12,
    Severity.LOW: 5,
    Severity.INFO: 0,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Event:
    """A single normalized artifact record placed on the incident timeline.

    Attributes:
        timestamp: Parsed event time, or ``None`` when the artifact carries no
            reliable timestamp (e.g. unstamped shell history).
        source: Parser identifier that produced the event (``auth_log``,
            ``web_access`` ...).
        host: Best-effort host identifier extracted from the artifact.
        message: Human-readable summary of the event.
        raw: Original line/record, retained for evidence and reporting.
        fields: Parser-specific structured fields (user, src_ip, status ...).
        path: Source artifact path.
        line_no: 1-based line number within the source artifact.
    """

    timestamp: datetime | None
    source: str
    message: str
    raw: str = ""
    host: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    path: str = ""
    line_no: int = 0

    def get(self, key: str, default: Any = None) -> Any:
        """Convenience accessor for :attr:`fields`."""
        return self.fields.get(key, default)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "host": self.host,
            "message": self.message,
            "fields": self.fields,
            "path": self.path,
            "line_no": self.line_no,
        }


@dataclass
class Finding:
    """A detection produced by a rule, optionally backed by related events."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    mitre: list[str] = field(default_factory=list)
    confidence: int = 80
    events: list[Event] = field(default_factory=list)

    @property
    def first_seen(self) -> datetime | None:
        """Earliest timestamp among related events, if any."""
        stamps = [e.timestamp for e in self.events if e.timestamp is not None]
        return min(stamps) if stamps else None

    @property
    def last_seen(self) -> datetime | None:
        """Latest timestamp among related events, if any."""
        stamps = [e.timestamp for e in self.events if e.timestamp is not None]
        return max(stamps) if stamps else None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "mitre": self.mitre,
            "confidence": self.confidence,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_count": len(self.events),
            "evidence": [e.to_dict() for e in self.events[:25]],
        }


@dataclass
class IncidentReport:
    """Aggregated triage result: events, findings, score, and verdict."""

    findings: list[Finding] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    score: int = 0
    verdict: str = "CLEAN"
    artifacts: list[str] = field(default_factory=list)
    generated_at: str = ""
    tool_version: str = ""

    @property
    def severity_counts(self) -> dict[str, int]:
        """Count of findings per severity label."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full report to a JSON-friendly dictionary."""
        return {
            "tool": "ir-commander",
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "score": self.score,
            "verdict": self.verdict,
            "artifacts": self.artifacts,
            "event_count": len(self.events),
            "finding_count": len(self.findings),
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }
