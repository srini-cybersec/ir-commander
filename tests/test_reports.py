"""Tests for report renderers."""

from __future__ import annotations

import json

import pytest

from ir_commander.config import Config
from ir_commander.models import IncidentReport
from ir_commander.parsers import parse_text
from ir_commander.report import (
    render,
    render_console,
    render_csv,
    render_html,
    render_json,
    render_sarif,
)
from ir_commander.triage import analyze_events
from tests.conftest import AUTH_LOG

YEAR = 2026


def _report() -> IncidentReport:
    events = parse_text(AUTH_LOG, Config(), YEAR)
    report = analyze_events(events, Config())
    report.artifacts = ["auth.log"]
    return report


def test_render_json_valid():
    data = json.loads(render_json(_report()))
    assert data["tool"] == "ir-commander"
    assert data["finding_count"] >= 1


def test_render_csv_has_header_and_rows():
    out = render_csv(_report())
    lines = out.strip().splitlines()
    assert lines[0].startswith("rule_id,")
    assert len(lines) > 1


def test_render_sarif_schema():
    doc = json.loads(render_sarif(_report()))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "IR-Commander"
    assert run["results"]
    assert all("ruleId" in r for r in run["results"])


def test_render_sarif_empty_report():
    doc = json.loads(render_sarif(IncidentReport()))
    assert doc["runs"][0]["results"] == []


def test_render_html_contains_findings():
    html = render_html(_report())
    assert "<html" in html
    assert "IR-Commander" in html
    assert "IRC-" in html


def test_render_html_escapes(monkeypatch):
    report = _report()
    report.findings[0].title = "<script>alert(1)</script>"
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_dispatch_and_unknown():
    report = _report()
    assert render(report, "json")
    with pytest.raises(ValueError):
        render(report, "bogus")


def test_render_console_runs(capsys):
    render_console(_report(), timeline_rows=3)
    captured = capsys.readouterr()
    assert "IR-COMMANDER" in captured.out
    assert "Verdict" in captured.out


def test_render_console_clean(capsys):
    render_console(IncidentReport(verdict="CLEAN"))
    assert "clean" in capsys.readouterr().out.lower()
