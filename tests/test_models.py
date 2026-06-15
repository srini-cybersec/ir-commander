"""Tests for core data models."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ir_commander.models import Event, Finding, IncidentReport, Severity


def test_severity_ordering_and_weight():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.LOW < Severity.MEDIUM
    assert Severity.HIGH >= Severity.HIGH
    assert Severity.INFO <= Severity.LOW
    assert Severity.CRITICAL.weight > Severity.LOW.weight
    assert Severity.CRITICAL.rank == 4


def test_severity_from_name_roundtrip():
    assert Severity.from_name("critical") is Severity.CRITICAL
    assert Severity.from_name(" HIGH ") is Severity.HIGH
    with pytest.raises(ValueError):
        Severity.from_name("bogus")


def test_severity_comparison_with_non_severity():
    assert Severity.HIGH.__gt__("x") is NotImplemented


def test_event_to_dict_and_get():
    ts = datetime(2026, 6, 14, tzinfo=UTC)
    event = Event(ts, "auth_log", "msg", raw="raw", fields={"user": "root"})
    assert event.get("user") == "root"
    assert event.get("missing", "d") == "d"
    data = event.to_dict()
    assert data["source"] == "auth_log"
    assert data["timestamp"].startswith("2026-06-14")


def test_event_to_dict_no_timestamp():
    assert Event(None, "process_list", "p").to_dict()["timestamp"] is None


def test_finding_first_last_seen():
    a = Event(datetime(2026, 1, 1, tzinfo=UTC), "s", "a")
    b = Event(datetime(2026, 1, 3, tzinfo=UTC), "s", "b")
    c = Event(None, "s", "c")
    finding = Finding(
        rule_id="R1",
        title="t",
        severity=Severity.HIGH,
        description="d",
        remediation="r",
        mitre=["T1059"],
        events=[a, b, c],
    )
    assert finding.first_seen == a.timestamp
    assert finding.last_seen == b.timestamp
    d = finding.to_dict()
    assert d["event_count"] == 3
    assert d["mitre"] == ["T1059"]


def test_finding_no_timestamps():
    finding = Finding("R", "t", Severity.LOW, "d", "r", events=[Event(None, "s", "m")])
    assert finding.first_seen is None
    assert finding.last_seen is None


def test_incident_report_severity_counts():
    findings = [
        Finding("A", "a", Severity.CRITICAL, "", ""),
        Finding("B", "b", Severity.HIGH, "", ""),
        Finding("C", "c", Severity.HIGH, "", ""),
    ]
    report = IncidentReport(findings=findings, score=90, verdict="CRITICAL")
    counts = report.severity_counts
    assert counts["HIGH"] == 2
    assert counts["CRITICAL"] == 1
    data = report.to_dict()
    assert data["finding_count"] == 3
    assert data["tool"] == "ir-commander"
