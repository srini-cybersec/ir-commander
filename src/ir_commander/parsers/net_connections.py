"""Parser for network-connection snapshots (``netstat -tunap`` / ``ss -tunap``).

Like process listings these are point-in-time artifacts. Events expose the
local/remote address, port, and state so the engine can flag listeners on
suspicious ports and established connections to unexpected hosts.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Event
from .base import ArtifactParser, make_event

# netstat: Proto Recv-Q Send-Q Local-Address Foreign-Address State PID/Program
_NETSTAT = re.compile(
    r"^(?P<proto>tcp6?|udp6?)\s+\d+\s+\d+\s+"
    r"(?P<local>\S+)\s+(?P<remote>\S+)\s+"
    r"(?P<state>[A-Z_]+)?\s*(?P<prog>\S+)?"
)
# ss: Netid State Recv-Q Send-Q Local-Address:Port Peer-Address:Port Process
_SS = re.compile(
    r"^(?P<proto>tcp|udp)\s+(?P<state>\S+)\s+\d+\s+\d+\s+"
    r"(?P<local>\S+)\s+(?P<remote>\S+)"
)


def _split_hostport(addr: str) -> tuple[str, str]:
    """Split ``host:port`` keeping IPv6 brackets/colons intact."""
    if addr.startswith("["):  # [::1]:80
        host, _, port = addr.rpartition("]:")
        return host.lstrip("["), port
    host, _, port = addr.rpartition(":")
    return (host or addr), port


class NetConnectionsParser(ArtifactParser):
    """Parse netstat/ss snapshots into network-connection events."""

    name = "net_connections"
    description = "Network connections snapshot (netstat / ss)"

    def sniff(self, sample: list[str]) -> float:
        if not sample:
            return 0.0
        joined = " ".join(sample[:3]).lower()
        if "local address" in joined and "foreign address" in joined:
            return 0.95
        if "netid" in joined and "peer address" in joined:
            return 0.95
        rows = sum(1 for line in sample if _NETSTAT.match(line) or _SS.match(line))
        return min(0.8, rows / max(1, len(sample))) if rows >= 2 else 0.0

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        for line_no, text in lines:
            low = text.lower()
            if low.lstrip().startswith(("proto", "netid", "active")):
                continue
            m = _NETSTAT.match(text) or _SS.match(text)
            if not m:
                continue
            local_host, local_port = _split_hostport(m.group("local"))
            remote_host, remote_port = _split_hostport(m.group("remote"))
            state = (m.groupdict().get("state") or "").strip()
            prog = (m.groupdict().get("prog") or "").strip()
            yield make_event(
                None,
                self.name,
                f'{m.group("proto")} {m.group("local")} -> '
                f'{m.group("remote")} {state}'.strip(),
                text,
                host=self.host_label(""),
                fields={
                    "kind": "network_connection",
                    "proto": m.group("proto"),
                    "local_host": local_host,
                    "local_port": local_port,
                    "remote_host": remote_host,
                    "remote_port": remote_port,
                    "state": state,
                    "program": prog,
                },
                path=path,
                line_no=line_no,
            )
