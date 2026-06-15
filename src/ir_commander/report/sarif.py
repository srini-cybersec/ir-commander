"""SARIF 2.1.0 report renderer for GitHub Code Scanning integration.

Each finding becomes a SARIF result; each rule becomes a reporting descriptor.
Evidence events with a known source path are emitted as result locations so
findings link back to the artifact and line that triggered them.
"""

from __future__ import annotations

import json

from .. import __version__
from ..models import Finding, IncidentReport, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _rule_descriptor(finding: Finding) -> dict[str, object]:
    return {
        "id": finding.rule_id,
        "name": finding.rule_id.replace("-", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "helpUri": "https://attack.mitre.org/techniques/"
        + (finding.mitre[0].split(".")[0] if finding.mitre else "T1059"),
        "help": {"text": finding.remediation},
        "properties": {
            "tags": ["security", "incident-response", *finding.mitre],
            "security-severity": _SECURITY_SEVERITY[finding.severity],
        },
    }


def _locations(finding: Finding) -> list[dict[str, object]]:
    locations: list[dict[str, object]] = []
    for event in finding.events:
        if not event.path:
            continue
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": event.path},
                    "region": {"startLine": max(1, event.line_no)},
                }
            }
        )
    if not locations:
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "incident"},
                    "region": {"startLine": 1},
                }
            }
        )
    return locations


def render_sarif(report: IncidentReport) -> str:
    """Render the incident report as a SARIF 2.1.0 document."""
    seen: dict[str, dict[str, object]] = {}
    rules: list[dict[str, object]] = []
    results: list[dict[str, object]] = []
    for finding in report.findings:
        if finding.rule_id not in seen:
            descriptor = _rule_descriptor(finding)
            seen[finding.rule_id] = descriptor
            rules.append(descriptor)
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.description}"},
                "locations": _locations(finding),
                "properties": {
                    "mitre": finding.mitre,
                    "confidence": finding.confidence,
                    "event_count": len(finding.events),
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "IR-Commander",
                        "version": __version__,
                        "informationUri": "https://github.com/srini-cybersec/ir-commander",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)
