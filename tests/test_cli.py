"""Tests for the Click command-line interface."""

from __future__ import annotations

import json

from click.testing import CliRunner

from ir_commander import __version__
from ir_commander.main import cli

YEAR = "2026"


def test_version_command():
    result = CliRunner().invoke(cli, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_rules_console():
    result = CliRunner().invoke(cli, ["rules"])
    assert result.exit_code == 0
    assert "IRC-AUTH-001" in result.output


def test_rules_json():
    result = CliRunner().invoke(cli, ["rules", "-f", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert any(r["rule_id"] == "IRC-CMD-001" for r in data)


def test_triage_console(incident_dir):
    result = CliRunner().invoke(
        cli, ["triage", str(incident_dir), "--assume-year", YEAR]
    )
    assert result.exit_code == 0
    assert "CRITICAL" in result.output


def test_triage_json_output_file(incident_dir, tmp_path):
    out = tmp_path / "rep.json"
    result = CliRunner().invoke(
        cli,
        [
            "triage",
            str(incident_dir),
            "--assume-year",
            YEAR,
            "-f",
            "json",
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 0
    data = json.loads(out.read_text())
    assert data["verdict"] == "CRITICAL"


def test_triage_fail_on_trips_exit(incident_dir):
    result = CliRunner().invoke(
        cli,
        [
            "triage",
            str(incident_dir),
            "--assume-year",
            YEAR,
            "-f",
            "json",
            "--fail-on",
            "HIGH",
        ],
    )
    assert result.exit_code == 2


def test_triage_exclude_rule(incident_dir):
    result = CliRunner().invoke(
        cli,
        [
            "triage",
            str(incident_dir),
            "--assume-year",
            YEAR,
            "-f",
            "json",
            "--exclude-rule",
            "IRC-AUTH-001",
        ],
    )
    data = json.loads(result.output)
    assert all(f["rule_id"] != "IRC-AUTH-001" for f in data["findings"])


def test_triage_clean_exit(tmp_path):
    clean = tmp_path / "clean.log"
    clean.write_text("Jun 14 10:00:00 web01 systemd[1]: Started Session 1.\n")
    result = CliRunner().invoke(
        cli, ["triage", str(clean), "--assume-year", YEAR, "--fail-on", "LOW"]
    )
    assert result.exit_code == 0


def test_timeline_command(incident_dir):
    result = CliRunner().invoke(
        cli, ["timeline", str(incident_dir), "--assume-year", YEAR, "--limit", "5"]
    )
    assert result.exit_code == 0
    assert "Super-timeline" in result.output


def test_force_parser_choice(incident_dir):
    result = CliRunner().invoke(
        cli,
        [
            "triage",
            str(incident_dir / "auth.log"),
            "--assume-year",
            YEAR,
            "--force-parser",
            "auth_log",
            "-f",
            "json",
        ],
    )
    assert result.exit_code == 0
