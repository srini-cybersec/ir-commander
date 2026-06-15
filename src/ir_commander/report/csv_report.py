"""CSV report renderer (one row per finding)."""

from __future__ import annotations

import csv
import io

from ..models import IncidentReport

_HEADER = [
    "rule_id",
    "title",
    "severity",
    "confidence",
    "mitre",
    "event_count",
    "first_seen",
    "last_seen",
    "description",
    "remediation",
]


def render_csv(report: IncidentReport) -> str:
    """Render findings as CSV text."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(_HEADER)
    for finding in report.findings:
        writer.writerow(
            [
                finding.rule_id,
                finding.title,
                finding.severity.value,
                finding.confidence,
                ";".join(finding.mitre),
                len(finding.events),
                finding.first_seen.isoformat() if finding.first_seen else "",
                finding.last_seen.isoformat() if finding.last_seen else "",
                finding.description,
                finding.remediation,
            ]
        )
    return buffer.getvalue()
