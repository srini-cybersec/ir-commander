"""Parser for Linux authentication logs (``/var/log/auth.log`` / ``secure``).

Extracts structured fields from sshd, sudo, and account-management events so
the detection engine can reason about brute force, privilege escalation, and
persistence without re-parsing free text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Event
from .base import ArtifactParser, make_event
from .timeutil import parse_syslog_ts

# Process tag inside a syslog line: "host program[pid]:" or "host program:".
_PROC_RE = re.compile(
    r"^\S+\s+(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

_SSH_FAIL = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_SSH_OK = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive\S*) for "
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SUDO_CMD = re.compile(
    r"(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*"
    r"USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_SUDO_FAIL = re.compile(r"authentication failure;.*?(?:ruser=|user=)(?P<user>\S+)?")
_NEW_USER = re.compile(
    r"new user: name=(?P<user>[^,]+),\s*UID=(?P<uid>\d+),\s*GID=(?P<gid>\d+)"
)
_NEW_GROUP = re.compile(r"new group: name=(?P<group>[^,]+),\s*GID=(?P<gid>\d+)")
_PASSWD = re.compile(r"password changed for (?P<user>\S+)")


class AuthLogParser(ArtifactParser):
    """Parse Linux auth.log / secure authentication events."""

    name = "auth_log"
    description = "Linux authentication log (sshd, sudo, account management)"

    def sniff(self, sample: list[str]) -> float:
        hits = 0
        for line in sample:
            if "sshd[" in line or "sudo:" in line or "pam_unix(" in line:
                hits += 1
        return min(1.0, hits / 4) if hits else 0.0

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        for line_no, text in lines:
            ts = parse_syslog_ts(text, self.assume_year, self.utc_offset_hours)
            proc = _PROC_RE.match(text)
            if not proc:
                continue
            host = self.host_label(proc.group("host"))
            prog = proc.group("prog")
            msg = proc.group("msg")
            event = self._classify(prog, msg)
            if event is None:
                continue
            kind, summary, fields = event
            fields["program"] = prog
            yield make_event(
                ts,
                self.name,
                summary,
                text,
                host=host,
                fields={"kind": kind, **fields},
                path=path,
                line_no=line_no,
            )

    def _classify(
        self, prog: str, msg: str
    ) -> tuple[str, str, dict[str, object]] | None:
        """Map a single auth message to (kind, summary, fields)."""
        if m := _SSH_FAIL.search(msg):
            return (
                "ssh_failed",
                f"SSH failed password for {m.group('user')} from {m.group('ip')}",
                {
                    "user": m.group("user"),
                    "src_ip": m.group("ip"),
                    "port": m.group("port"),
                },
            )
        if m := _SSH_OK.search(msg):
            return (
                "ssh_accepted",
                f"SSH accepted {m.group('method')} for "
                f"{m.group('user')} from {m.group('ip')}",
                {
                    "user": m.group("user"),
                    "src_ip": m.group("ip"),
                    "port": m.group("port"),
                    "method": m.group("method"),
                },
            )
        if m := _SSH_INVALID.search(msg):
            return (
                "ssh_invalid_user",
                f"SSH invalid user {m.group('user')} from {m.group('ip')}",
                {"user": m.group("user"), "src_ip": m.group("ip")},
            )
        if m := _SUDO_CMD.search(msg):
            return (
                "sudo_command",
                f"sudo: {m.group('user')} ran {m.group('cmd')} as {m.group('target')}",
                {
                    "user": m.group("user"),
                    "target_user": m.group("target"),
                    "command": m.group("cmd"),
                    "pwd": m.group("pwd"),
                },
            )
        if "authentication failure" in msg and prog == "sudo":
            m2 = _SUDO_FAIL.search(msg)
            user = m2.group("user") if m2 and m2.group("user") else "unknown"
            return (
                "sudo_auth_failure",
                f"sudo authentication failure for {user}",
                {"user": user},
            )
        if m := _NEW_USER.search(msg):
            return (
                "user_add",
                f"new user created: {m.group('user')} (UID={m.group('uid')})",
                {
                    "user": m.group("user"),
                    "uid": m.group("uid"),
                    "gid": m.group("gid"),
                },
            )
        if m := _NEW_GROUP.search(msg):
            return (
                "group_add",
                f"new group created: {m.group('group')} (GID={m.group('gid')})",
                {"group": m.group("group"), "gid": m.group("gid")},
            )
        if m := _PASSWD.search(msg):
            return (
                "password_change",
                f"password changed for {m.group('user')}",
                {"user": m.group("user")},
            )
        return None
