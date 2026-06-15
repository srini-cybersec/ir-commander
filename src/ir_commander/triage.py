"""High-level triage orchestration.

``run_triage`` is the single entry point used by both the CLI and the example
scripts: it parses artifacts, builds the timeline, runs detection, scores the
incident, and returns a fully populated :class:`IncidentReport`.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from . import __version__
from .config import Config
from .detect.engine import DetectionEngine
from .models import Event, IncidentReport
from .parsers import collect_events
from .scoring import score_findings, verdict_for
from .timeline import build_timeline


def _now_iso() -> str:
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def analyze_events(events: list[Event], config: Config) -> IncidentReport:
    """Run detection and scoring over already-parsed ``events``."""
    timeline = build_timeline(events)
    engine = DetectionEngine(config)
    findings = engine.run(timeline)
    # Honor the per-finding evidence cap from configuration.
    for finding in findings:
        finding.events = finding.events[: config.max_evidence]
    score = score_findings(findings)
    return IncidentReport(
        findings=findings,
        events=timeline,
        score=score,
        verdict=verdict_for(score),
        generated_at=_now_iso(),
        tool_version=__version__,
    )


def run_triage(
    paths: Iterable[str],
    config: Config,
    assume_year: int,
    force: str | None = None,
) -> IncidentReport:
    """Parse ``paths`` and produce a complete incident report."""
    events, parsed = collect_events(paths, config, assume_year, force=force)
    report = analyze_events(events, config)
    report.artifacts = parsed
    return report
