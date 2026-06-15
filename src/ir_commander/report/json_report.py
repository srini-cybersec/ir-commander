"""JSON report renderer."""

from __future__ import annotations

import json

from ..models import IncidentReport


def render_json(report: IncidentReport, indent: int = 2) -> str:
    """Serialize the full incident report to a JSON string."""
    return json.dumps(report.to_dict(), indent=indent, sort_keys=False)
