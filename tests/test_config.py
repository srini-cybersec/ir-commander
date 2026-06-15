"""Tests for configuration resolution."""

from __future__ import annotations

import pytest

from ir_commander.config import Config
from ir_commander.models import Severity


def test_defaults():
    config = Config()
    assert config.min_severity is Severity.INFO
    assert config.fail_on is None
    assert config.brute_force_threshold == 5
    assert config.is_rule_enabled("IRC-AUTH-001")


def test_from_env(monkeypatch):
    monkeypatch.setenv("IRC_MIN_SEVERITY", "high")
    monkeypatch.setenv("IRC_FAIL_ON", "critical")
    monkeypatch.setenv("IRC_EXCLUDE_RULES", "IRC-WEB-001, IRC-WEB-002")
    monkeypatch.setenv("IRC_BRUTE_FORCE_THRESHOLD", "9")
    monkeypatch.setenv("IRC_MAX_EVIDENCE", "3")
    monkeypatch.setenv("IRC_HOST", "host42")
    monkeypatch.setenv("IRC_UTC_OFFSET_HOURS", "-5")
    config = Config.from_env()
    assert config.min_severity is Severity.HIGH
    assert config.fail_on is Severity.CRITICAL
    assert "IRC-WEB-001" in config.excluded_rules
    assert not config.is_rule_enabled("IRC-WEB-002")
    assert config.brute_force_threshold == 9
    assert config.max_evidence == 3
    assert config.host == "host42"
    assert config.utc_offset_hours == -5


def test_with_overrides_ignores_none():
    config = Config(brute_force_threshold=5)
    updated = config.with_overrides(brute_force_threshold=None, host="h")
    assert updated.brute_force_threshold == 5
    assert updated.host == "h"


def test_from_env_empty(monkeypatch):
    for key in list(__import__("os").environ):
        if key.startswith("IRC_"):
            monkeypatch.delenv(key, raising=False)
    config = Config.from_env()
    assert config.min_severity is Severity.INFO
    assert config.excluded_rules == frozenset()


def test_invalid_severity_env(monkeypatch):
    monkeypatch.setenv("IRC_MIN_SEVERITY", "nope")
    with pytest.raises(ValueError):
        Config.from_env()
