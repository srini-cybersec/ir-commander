"""Tests for the detection engine, timeline, scoring, and triage orchestration."""

from __future__ import annotations

from datetime import UTC, datetime

from ir_commander.config import Config
from ir_commander.detect.engine import DetectionEngine
from ir_commander.detect.mitre import technique_name
from ir_commander.models import Event, Finding, Severity
from ir_commander.parsers import parse_text
from ir_commander.scoring import score_findings, verdict_for
from ir_commander.timeline import build_timeline, source_breakdown, time_bounds
from ir_commander.triage import analyze_events, run_triage
from tests.conftest import AUTH_LOG

YEAR = 2026


def test_engine_min_severity_filter():
    events = parse_text(AUTH_LOG, Config(), YEAR)
    high_only = DetectionEngine(Config(min_severity=Severity.CRITICAL)).run(events)
    assert all(f.severity is Severity.CRITICAL for f in high_only)


def test_engine_excludes_rules():
    events = parse_text(AUTH_LOG, Config(), YEAR)
    cfg = Config(excluded_rules=frozenset({"IRC-AUTH-001"}))
    findings = DetectionEngine(cfg).run(events)
    assert all(f.rule_id != "IRC-AUTH-001" for f in findings)


def test_engine_sorted_by_severity():
    events = parse_text(AUTH_LOG, Config(), YEAR)
    findings = DetectionEngine(Config()).run(events)
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)


def test_engine_handles_rule_exception():
    class Boom:
        rule_id = "BOOM"

        def evaluate(self, events, config):
            raise RuntimeError("kaboom")

    engine = DetectionEngine(Config(), rules=[Boom()])
    assert engine.run([]) == []


def test_max_severity():
    findings = [
        Finding("A", "a", Severity.LOW, "", ""),
        Finding("B", "b", Severity.HIGH, "", ""),
    ]
    assert DetectionEngine.max_severity(findings) is Severity.HIGH
    assert DetectionEngine.max_severity([]) is None


def test_timeline_orders_timestamped_first():
    a = Event(datetime(2026, 1, 2, tzinfo=UTC), "s", "a")
    b = Event(datetime(2026, 1, 1, tzinfo=UTC), "s", "b")
    c = Event(None, "s", "c")
    ordered = build_timeline([a, c, b])
    assert ordered[0] is b and ordered[1] is a and ordered[2] is c


def test_timeline_naive_and_aware_mix():
    naive = Event(datetime(2026, 1, 1), "s", "naive")
    aware = Event(datetime(2026, 1, 1, tzinfo=UTC), "s", "aware")
    # Should not raise comparing naive vs aware.
    assert len(build_timeline([naive, aware])) == 2


def test_time_bounds_and_source_breakdown():
    a = Event(datetime(2026, 1, 1, tzinfo=UTC), "auth_log", "a")
    b = Event(datetime(2026, 1, 5, tzinfo=UTC), "web_access", "b")
    lo, hi = time_bounds([a, b])
    assert lo == a.timestamp and hi == b.timestamp
    assert time_bounds([Event(None, "s", "x")]) == (None, None)
    assert source_breakdown([a, b]) == {"auth_log": 1, "web_access": 1}


def test_scoring_and_verdict():
    assert score_findings([]) == 0
    assert verdict_for(0) == "CLEAN"
    crit = [Finding("A", "a", Severity.CRITICAL, "", "")]
    assert score_findings(crit) >= 40
    assert verdict_for(score_findings(crit)) in {"MODERATE", "HIGH_RISK"}
    # Flood of LOW cannot exceed its tier cap.
    lows = [Finding(f"L{i}", "l", Severity.LOW, "", "") for i in range(50)]
    assert score_findings(lows) <= 12


def test_verdict_thresholds():
    assert verdict_for(80) == "CRITICAL"
    assert verdict_for(55) == "HIGH_RISK"
    assert verdict_for(30) == "MODERATE"
    assert verdict_for(1) == "LOW_RISK"


def test_technique_name():
    assert technique_name("T1110") == "Brute Force"
    assert technique_name("T1505.003") == "Server Software Component"
    assert technique_name("T9999") == "Unknown Technique"


def test_analyze_events_caps_evidence():
    events = parse_text(AUTH_LOG, Config(max_evidence=1), YEAR)
    report = analyze_events(events, Config(max_evidence=1))
    assert all(len(f.events) <= 1 for f in report.findings)


def test_run_triage_full(incident_dir):
    report = run_triage([str(incident_dir)], Config(), YEAR)
    assert report.verdict == "CRITICAL"
    assert report.score == 100
    assert len(report.artifacts) == 5
    ids = {f.rule_id for f in report.findings}
    assert {"IRC-AUTH-002", "IRC-CMD-001", "IRC-WEB-001"} <= ids
