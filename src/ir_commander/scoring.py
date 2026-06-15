"""Incident risk scoring and verdict assignment.

The score is a bounded 0-100 value. Each severity tier contributes its weight
per finding, but contributions are capped per tier so a flood of low-severity
noise cannot drown out (or inflate past) a genuine critical finding. The first
finding in a tier counts fully; additional findings add with diminishing
returns.
"""

from __future__ import annotations

from .models import Finding, Severity

#: Maximum total points any single severity tier may contribute.
_TIER_CAP: dict[Severity, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 60,
    Severity.MEDIUM: 30,
    Severity.LOW: 12,
    Severity.INFO: 0,
}


def score_findings(findings: list[Finding]) -> int:
    """Return a 0-100 incident risk score from ``findings``."""
    per_tier: dict[Severity, float] = {sev: 0.0 for sev in Severity}
    counts: dict[Severity, int] = {sev: 0 for sev in Severity}
    for finding in findings:
        sev = finding.severity
        counts[sev] += 1
        # Diminishing returns: full weight for the first, then halved repeatedly.
        increment = sev.weight * (0.5 ** (counts[sev] - 1))
        per_tier[sev] = min(_TIER_CAP[sev], per_tier[sev] + increment)
    total = sum(per_tier.values())
    return max(0, min(100, round(total)))


def verdict_for(score: int) -> str:
    """Map a numeric score to a five-level verdict label."""
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH_RISK"
    if score >= 30:
        return "MODERATE"
    if score >= 1:
        return "LOW_RISK"
    return "CLEAN"
