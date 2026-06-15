"""Tests for artifact parsers and the detection/auto-selection registry."""

from __future__ import annotations

import pytest

from ir_commander.config import Config
from ir_commander.parsers import (
    collect_events,
    detect_parser,
    discover_files,
    parse_text,
)
from tests.conftest import ACCESS_LOG, AUTH_LOG, BASH_HISTORY, NETSTAT, PS_AUX

YEAR = 2026


def _kinds(events):
    return {e.get("kind") for e in events}


def test_auth_log_parsing():
    events = parse_text(AUTH_LOG, Config(), YEAR)
    assert all(e.source == "auth_log" for e in events)
    kinds = _kinds(events)
    assert {"ssh_failed", "ssh_accepted", "user_add", "password_change"} <= kinds
    accepted = [e for e in events if e.get("kind") == "ssh_accepted"]
    assert accepted[0].get("src_ip") == "203.0.113.66"


def test_auth_log_sudo_command():
    events = parse_text(AUTH_LOG, Config(), YEAR)
    sudo = [e for e in events if e.get("kind") == "sudo_command"]
    assert sudo and "useradd" in sudo[0].get("command")


def test_shell_history_timestamps():
    events = parse_text(BASH_HISTORY, Config(), YEAR)
    assert all(e.get("kind") == "shell_command" for e in events)
    assert events[0].timestamp is not None
    assert events[0].get("command") == "whoami"


def test_shell_history_zsh():
    text = ": 1718330000:0;ls -la\n: 1718330001:5;cat /etc/passwd\n"
    events = parse_text(text, Config(), YEAR, force="shell_history")
    assert len(events) == 2
    assert events[1].get("command") == "cat /etc/passwd"


def test_web_access_parsing():
    events = parse_text(ACCESS_LOG, Config(), YEAR)
    assert all(e.get("kind") == "http_request" for e in events)
    assert events[0].get("status") == 200
    assert events[0].get("src_ip") == "198.51.100.23"


def test_process_list_parsing():
    events = parse_text(PS_AUX, Config(), YEAR)
    assert all(e.get("kind") == "process" for e in events)
    cmds = [e.get("command") for e in events]
    assert any("miner" in c for c in cmds)
    assert all(e.timestamp is None for e in events)


def test_netstat_parsing():
    events = parse_text(NETSTAT, Config(), YEAR)
    assert all(e.get("kind") == "network_connection" for e in events)
    listener = [e for e in events if e.get("state") == "LISTEN"]
    assert listener[0].get("local_port") == "4444"


def test_detect_parser_selects_specific():
    parsers_cfg = Config()
    from ir_commander.parsers import build_parsers

    parsers = build_parsers(parsers_cfg, YEAR)
    assert detect_parser(parsers, AUTH_LOG).name == "auth_log"
    assert detect_parser(parsers, ACCESS_LOG).name == "web_access"
    assert detect_parser(parsers, PS_AUX).name == "process_list"
    assert detect_parser(parsers, NETSTAT).name == "net_connections"


def test_detect_parser_none_for_empty():
    from ir_commander.parsers import build_parsers

    parsers = build_parsers(Config(), YEAR)
    assert detect_parser(parsers, "") is None


def test_parse_text_unknown_parser_raises():
    with pytest.raises(ValueError):
        parse_text(AUTH_LOG, Config(), YEAR, force="does_not_exist")


def test_host_override():
    events = parse_text(AUTH_LOG, Config(host="OVERRIDE"), YEAR)
    assert all(e.host == "OVERRIDE" for e in events)


def test_collect_events_directory(incident_dir):
    events, parsed = collect_events([str(incident_dir)], Config(), YEAR)
    assert len(parsed) == 5
    assert len(events) > 20


def test_discover_files(incident_dir, tmp_path):
    files = discover_files([str(incident_dir)])
    assert len(files) == 5
    single = discover_files([str(incident_dir / "auth.log")])
    assert len(single) == 1
    assert discover_files([str(tmp_path / "nope")]) == []
