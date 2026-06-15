"""Detection engine that runs the rule pack over a normalized event list."""

from __future__ import annotations

from ..config import Config
from ..models import Event, Finding, Severity
from .rules import ALL_RULES, Rule


class DetectionEngine:
    """Apply detection rules to events and return filtered, sorted findings."""

    def __init__(self, config: Config, rules: list[Rule] | None = None) -> None:
        self.config = config
        self.rules = rules if rules is not None else ALL_RULES

    @property
    def enabled_rules(self) -> list[Rule]:
        """Rules not excluded by configuration."""
        return [r for r in self.rules if self.config.is_rule_enabled(r.rule_id)]

    def run(self, events: list[Event]) -> list[Finding]:
        """Evaluate every enabled rule and return findings.

        Findings below the configured minimum severity are dropped, and the
        remainder are sorted by severity (highest first) then rule id for
        deterministic, reviewer-friendly output.
        """
        findings: list[Finding] = []
        for rule in self.enabled_rules:
            try:
                produced = rule.evaluate(events, self.config)
            except Exception:  # noqa: BLE001 - one bad rule must not abort triage
                continue
            for finding in produced:
                if finding.severity >= self.config.min_severity:
                    findings.append(finding)
        findings.sort(key=lambda f: (-f.severity.rank, f.rule_id))
        return findings

    @staticmethod
    def max_severity(findings: list[Finding]) -> Severity | None:
        """Return the highest severity among ``findings``, or ``None``."""
        if not findings:
            return None
        return max((f.severity for f in findings), key=lambda s: s.rank)
